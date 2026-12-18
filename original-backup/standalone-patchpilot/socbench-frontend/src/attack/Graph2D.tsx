import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import { gsap } from "gsap";
import {
  Briefcase,
  Monitor,
  User,
  Globe,
  Network,
  Cpu,
  FileText,
  Crosshair,
  Plus,
  Minus,
  Maximize2,
  type LucideIcon,
} from "lucide-react";
import {
  layout,
  bounds,
  bend,
  placeLabels,
  type LabelBox,
  type Vec,
} from "./layout";
import {
  INFERRED,
  OBSERVED,
  PULSE,
  TACTIC_LABEL,
  TYPE_NAME,
  degreeMap,
  nodeColor,
  type GraphEdge,
  type GraphNode,
  type Mode,
  type NodeType,
} from "./types";

export const ICON: Record<NodeType, LucideIcon> = {
  case: Briefcase,
  host: Monitor,
  user: User,
  ip: Network,
  domain: Globe,
  process: Cpu,
  file: FileText,
  technique: Crosshair,
};

export type Playhead = {
  nodeId: string | null;
  prevNodeId: string | null;
  trail: string[];
  index: number;
  /** Every entity touched by the current step (lit up during replay). */
  stepNodeIds?: string[];
};

type Props = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  shared: Set<string>;
  selectedId: string | null;
  highlightId: string | null;
  playhead: Playhead | null;
  mode: Mode;
  reducedMotion: boolean;
  /** Fold single-link leaf entities into a "+N" badge on their parent. */
  collapse?: boolean;
  onSelect: (id: string | null) => void;
};

const LEAF_TYPES = new Set<NodeType>([
  "process",
  "file",
  "domain",
  "ip",
  "user",
]);

function radius(n: GraphNode, degree: number) {
  const base = n.type === "case" ? 7 : n.type === "host" ? 10.5 : 7.5;
  return Math.min(22, base + Math.sqrt(degree) * 1.7);
}

/** Cluster key per node: the alerted entity (usually a host) of the node's first case. */
export function clusterKeys(nodes: GraphNode[], edges: GraphEdge[]) {
  const anchor = new Map<string, string>();
  for (const e of edges)
    if (e.relation === "case_entity" && e.source.startsWith("case:"))
      anchor.set(e.source.slice(5), e.target);
  const anchors = new Set(anchor.values());
  const groups = new Map<string, string>();
  for (const n of nodes) {
    if (anchors.has(n.id)) groups.set(n.id, n.id);
    else {
      /* entities spanning several alerted hosts stay free and settle between their islands */
      const owners = new Set(
        n.caseIds.map((c) => anchor.get(c)).filter(Boolean),
      );
      if (owners.size === 1) groups.set(n.id, [...owners][0]!);
    }
  }
  return groups;
}

/** Leaves that can fold into their only neighbour: id → parent id. */
export function foldableLeaves(
  nodes: GraphNode[],
  edges: GraphEdge[],
  shared: Set<string>,
) {
  const deg = degreeMap(edges);
  const parent = new Map<string, string>();
  for (const n of nodes) {
    if (!LEAF_TYPES.has(n.type) || shared.has(n.id) || deg.get(n.id) !== 1)
      continue;
    const e = edges.find((x) => x.source === n.id || x.target === n.id);
    if (e) parent.set(n.id, e.source === n.id ? e.target : e.source);
  }
  return parent;
}

function curve(a: Vec, b: Vec, id: string, amount = 0.14) {
  const c = bend(a, b, id, amount);
  return `M${a.x},${a.y} Q${c.x},${c.y} ${b.x},${b.y}`;
}

function short(label: string, max = 26) {
  return label.length > max ? label.slice(0, max - 1) + "…" : label;
}

export function Graph2D({
  nodes,
  edges,
  shared,
  selectedId,
  highlightId,
  playhead,
  mode,
  reducedMotion,
  collapse = true,
  onSelect,
}: Props) {
  const svgRef = useRef<SVGSVGElement>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const pulseRef = useRef<SVGCircleElement>(null);
  const segRef = useRef<SVGPathElement>(null);
  const [view, setView] = useState({ k: 1, x: 0, y: 0 });
  const [overrides, setOverrides] = useState<Map<string, Vec>>(new Map());
  const [hover, setHover] = useState<{
    id: string;
    x: number;
    y: number;
  } | null>(null);
  const drag = useRef<
    | { kind: "pan"; sx: number; sy: number; vx: number; vy: number }
    | { kind: "node"; id: string; moved: boolean }
    | null
  >(null);

  const degree = useMemo(() => degreeMap(edges), [edges]);
  const groups = useMemo(() => clusterKeys(nodes, edges), [nodes, edges]);
  const base = useMemo(
    () =>
      layout(
        nodes.map((n) => n.id),
        edges,
        2,
        {
          groups,
          spread: Math.max(420, Math.sqrt(nodes.length) * 78),
        },
      ),
    [nodes, edges, groups],
  );
  const pos = (id: string) =>
    overrides.get(id) ?? base.get(id) ?? { x: 0, y: 0, z: 0 };
  const box = useMemo(() => bounds(base.values(), 70), [base]);
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);
  const [size, setSize] = useState({ w: 800, h: 600 });
  useEffect(() => {
    const el = wrapRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width > 0 && height > 0) setSize({ w: width, h: height });
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  /* viewBox units per screen pixel at zoom 1 (preserveAspectRatio "meet") */
  const u = Math.max(box.w / size.w, box.h / size.h);
  /* screen-constant size for text and strokes, regardless of zoom */
  const sc = u / view.k;
  /* shrink marks on narrow canvases so a phone still shows structure */
  const fit = Math.min(1, Math.max(0.55, size.w / 820));

  useEffect(() => {
    setOverrides(new Map());
    setView({ k: 1, x: 0, y: 0 });
  }, [base]);

  /* ---- focus sets ---- */
  const trail = playhead?.trail ?? [];
  const trailSet = useMemo(() => new Set(trail), [trail.join("|")]);
  const stepSet = useMemo(
    () => new Set(playhead?.stepNodeIds ?? []),
    [playhead?.stepNodeIds?.join("|")],
  );
  const playing = Boolean(playhead?.nodeId);
  const focusId = selectedId ?? hover?.id ?? null;
  const neighbours = useMemo(() => {
    const s = new Set<string>();
    if (!focusId) return s;
    for (const e of edges) {
      if (e.source === focusId) s.add(e.target);
      if (e.target === focusId) s.add(e.source);
    }
    return s;
  }, [edges, focusId]);

  /* ---- leaf folding ---- */
  const leafParent = useMemo(
    () =>
      collapse
        ? foldableLeaves(nodes, edges, shared)
        : new Map<string, string>(),
    [collapse, nodes, edges, shared],
  );
  const hiddenIds = useMemo(() => {
    const hidden = new Set<string>();
    for (const [leaf, parent] of leafParent) {
      const open =
        parent === selectedId ||
        leaf === selectedId ||
        leaf === highlightId ||
        trailSet.has(leaf) ||
        stepSet.has(leaf);
      if (!open) hidden.add(leaf);
    }
    return hidden;
  }, [leafParent, selectedId, highlightId, trailSet, stepSet]);
  const folded = useMemo(() => {
    const count = new Map<string, number>();
    for (const leaf of hiddenIds) {
      const p = leafParent.get(leaf)!;
      count.set(p, (count.get(p) ?? 0) + 1);
    }
    return count;
  }, [hiddenIds, leafParent]);
  const shownNodes = useMemo(
    () => nodes.filter((n) => !hiddenIds.has(n.id)),
    [nodes, hiddenIds],
  );
  const shownEdges = useMemo(
    () =>
      edges.filter((e) => !hiddenIds.has(e.source) && !hiddenIds.has(e.target)),
    [edges, hiddenIds],
  );

  const nodeR = (n: GraphNode) =>
    radius(n, degree.get(n.id) ?? 0) *
    u *
    fit *
    Math.min(1, 0.55 + 0.45 / view.k);

  /* ---- cluster islands ---- */
  const islands = useMemo(() => {
    const members = new Map<string, Vec[]>();
    for (const n of shownNodes) {
      const g = groups.get(n.id);
      if (!g) continue;
      const list = members.get(g) ?? [];
      list.push(pos(n.id));
      members.set(g, list);
    }
    const all = [...members.entries()]
      .filter(([, pts]) => pts.length >= 3)
      .map(([g, pts]) => {
        const cx = pts.reduce((s, p) => s + p.x, 0) / pts.length;
        const cy = pts.reduce((s, p) => s + p.y, 0) / pts.length;
        const d = pts
          .map((p) => Math.hypot(p.x - cx, p.y - cy))
          .sort((a, b) => a - b);
        const r = d[Math.floor(d.length * 0.75)] ?? 0;
        return {
          id: g,
          x: cx,
          y: cy,
          r,
          n: pts.length,
          label: byId.get(g)?.label ?? g,
        };
      })
      .sort((a, b) => b.n - a.n);
    /* keep islands that read as separate places; drop ones swallowed by a bigger neighbour */
    const kept: typeof all = [];
    for (const c of all)
      if (
        !kept.some((k) => Math.hypot(k.x - c.x, k.y - c.y) < (k.r + c.r) * 0.75)
      )
        kept.push(c);
    return kept;
  }, [shownNodes, groups, base, overrides, byId]);

  /* ---- label placement (collision-free) ---- */
  const labelled = useMemo(() => {
    const obstacles: LabelBox[] = shownNodes
      .filter((n) => !isDim(n.id))
      .map((n) => {
        const p = pos(n.id);
        const r = nodeR(n);
        return { id: "o:" + n.id, x: p.x, y: p.y - r, w: r * 2, h: r * 2 };
      });
    const rank = (n: GraphNode) => {
      if (n.id === selectedId || n.id === highlightId) return 0;
      if (n.id === playhead?.nodeId || stepSet.has(n.id)) return 1;
      if (focusId && neighbours.has(n.id)) return 2;
      if (playing && trailSet.has(n.id)) return 3;
      if (n.type === "host" || shared.has(n.id)) return 4;
      return 5;
    };
    const candidates = [...shownNodes]
      .filter((n) => {
        if (n.type === "case")
          return n.id === selectedId || n.id === highlightId;
        const dim = isDim(n.id);
        return !dim;
      })
      .sort(
        (a, b) =>
          rank(a) - rank(b) ||
          (degree.get(b.id) ?? 0) - (degree.get(a.id) ?? 0),
      )
      .map((n) => {
        const p = pos(n.id);
        const text = short(n.label);
        return {
          id: n.id,
          x: p.x,
          y: p.y + nodeR(n) + 3 * sc,
          w: (text.length * 6.6 + 10) * sc,
          h: 16 * sc,
        };
      });
    const cap = Math.max(8, Math.round((size.w * size.h) / 14000));
    return placeLabels(candidates, cap, obstacles);
  }, [
    shownNodes,
    base,
    overrides,
    view.k,
    size,
    selectedId,
    highlightId,
    focusId,
    neighbours,
    playing,
    trailSet,
    stepSet,
  ]);

  function isDim(id: string) {
    if (selectedId) return id !== selectedId && !neighbours.has(id);
    if (playing) return !trailSet.has(id) && !stepSet.has(id);
    return false;
  }

  const toLocal = (clientX: number, clientY: number) => {
    const svg = svgRef.current;
    const ctm = svg?.getScreenCTM();
    if (!svg || !ctm) return { x: 0, y: 0 };
    const p = svg.createSVGPoint();
    p.x = clientX;
    p.y = clientY;
    const r = p.matrixTransform(ctm.inverse());
    return { x: r.x, y: r.y };
  };

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const wheel = (e: WheelEvent) => {
      e.preventDefault();
      const p = toLocal(e.clientX, e.clientY);
      setView((v) => {
        const k = Math.min(
          5,
          Math.max(0.35, v.k * (e.deltaY < 0 ? 1.12 : 1 / 1.12)),
        );
        return {
          k,
          x: p.x - ((p.x - v.x) * k) / v.k,
          y: p.y - ((p.y - v.y) * k) / v.k,
        };
      });
    };
    svg.addEventListener("wheel", wheel, { passive: false });
    return () => svg.removeEventListener("wheel", wheel);
  }, []);

  /* smooth zoom / pan with GSAP (instant under reduced motion) */
  const viewRef = useRef(view);
  viewRef.current = view;
  const animateView = (to: { k: number; x: number; y: number }) => {
    if (reducedMotion) return setView(to);
    const state = { ...viewRef.current };
    gsap.to(state, {
      ...to,
      duration: 0.7,
      ease: "power3.inOut",
      onUpdate: () => setView({ ...state }),
    });
  };
  const zoomBy = (factor: number) => {
    const v = viewRef.current;
    const cx = box.x + box.w / 2,
      cy = box.y + box.h / 2;
    const k = Math.min(5, Math.max(0.35, v.k * factor));
    animateView({
      k,
      x: cx - ((cx - v.x) * k) / v.k,
      y: cy - ((cy - v.y) * k) / v.k,
    });
  };

  useEffect(() => {
    if (!highlightId || !base.has(highlightId)) return;
    const p = base.get(highlightId)!;
    const cx = box.x + box.w / 2,
      cy = box.y + box.h / 2,
      k = 2;
    animateView({ k, x: cx - p.x * k, y: cy - p.y * k });
  }, [highlightId, base, box]);

  /* entrance: nodes pop in by cluster, links fade in behind them */
  useLayoutEffect(() => {
    const svg = svgRef.current;
    if (!svg || reducedMotion) return;
    const ctx = gsap.context(() => {
      gsap.fromTo(
        ".ap-node-inner",
        { scale: 0.2, opacity: 0 },
        {
          scale: 1,
          opacity: 1,
          duration: 0.55,
          ease: "back.out(1.8)",
          stagger: { amount: 0.7, from: "center" },
          transformOrigin: "50% 50%",
          clearProps: "opacity,transform,scale",
        },
      );
      gsap.fromTo(
        ".ap-edges, .ap-islands",
        { opacity: 0 },
        {
          opacity: 1,
          duration: 0.9,
          delay: 0.25,
          ease: "power1.out",
          clearProps: "opacity",
        },
      );
    }, svg);
    return () => ctx.revert();
  }, [base, reducedMotion]);

  /* replay: pulse travels to the new node and the newest trail segment draws itself */
  const target = playhead?.nodeId ? pos(playhead.nodeId) : null;
  const from = playhead?.prevNodeId ? pos(playhead.prevNodeId) : target;
  useEffect(() => {
    const el = pulseRef.current;
    if (!el || !target || !from) return;
    if (reducedMotion) {
      gsap.set(el, { attr: { cx: target.x, cy: target.y }, opacity: 1 });
      return;
    }
    const tl = gsap.timeline();
    tl.fromTo(
      el,
      { attr: { cx: from.x, cy: from.y, r: 5 * sc }, opacity: 1 },
      {
        attr: { cx: target.x, cy: target.y, r: 8 * sc },
        duration: 0.85,
        ease: "power2.inOut",
      },
    );
    if (segRef.current)
      tl.fromTo(
        segRef.current,
        { strokeDashoffset: 1 },
        { strokeDashoffset: 0, duration: 0.85, ease: "power2.inOut" },
        0,
      );
    return () => {
      tl.kill();
    };
  }, [playhead?.index, playhead?.nodeId, reducedMotion, base]);

  function down(e: ReactPointerEvent<SVGSVGElement>) {
    const nodeEl = (e.target as Element).closest("[data-node]");
    (e.currentTarget as Element).setPointerCapture(e.pointerId);
    if (nodeEl)
      drag.current = {
        kind: "node",
        id: nodeEl.getAttribute("data-node")!,
        moved: false,
      };
    else
      drag.current = {
        kind: "pan",
        sx: e.clientX,
        sy: e.clientY,
        vx: view.x,
        vy: view.y,
      };
  }
  function move(e: ReactPointerEvent<SVGSVGElement>) {
    const d = drag.current;
    if (!d) return;
    if (d.kind === "pan") {
      const a = toLocal(d.sx, d.sy),
        b = toLocal(e.clientX, e.clientY);
      setView((v) => ({ ...v, x: d.vx + (b.x - a.x), y: d.vy + (b.y - a.y) }));
    } else {
      const p = toLocal(e.clientX, e.clientY);
      const at = {
        x: (p.x - view.x) / view.k,
        y: (p.y - view.y) / view.k,
        z: 0,
      };
      const was = pos(d.id);
      if (!d.moved && Math.hypot(at.x - was.x, at.y - was.y) < 3 * sc) return;
      d.moved = true;
      setOverrides((m) => new Map(m).set(d.id, at));
    }
  }
  function up(e: ReactPointerEvent<SVGSVGElement>) {
    const d = drag.current;
    drag.current = null;
    if (d?.kind === "node" && !d.moved)
      onSelect(d.id === selectedId ? null : d.id);
    if (
      d?.kind === "pan" &&
      Math.abs(e.clientX - d.sx) + Math.abs(e.clientY - d.sy) < 4
    )
      onSelect(null);
  }

  const hovered = hover ? byId.get(hover.id) : undefined;
  const pulseColor = PULSE[mode];

  return (
    <div className="ap-canvas ap-canvas-2d" ref={wrapRef}>
      <svg
        ref={svgRef}
        className="ap-svg"
        viewBox={`${box.x} ${box.y} ${box.w} ${box.h}`}
        shapeRendering="geometricPrecision"
        textRendering="geometricPrecision"
        role="group"
        aria-label={`Attack graph, ${shownNodes.length} entities and ${shownEdges.length} relationships shown. Use Tab to move between entities and Enter to open details.`}
        onPointerDown={down}
        onPointerMove={move}
        onPointerUp={up}
        onPointerCancel={() => (drag.current = null)}
      >
        <defs>
          <marker
            id="ap-arrow"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="4"
            markerHeight="4"
            orient="auto-start-reverse"
          >
            <path d="M0,0 L10,5 L0,10 z" fill={pulseColor} />
          </marker>
          <radialGradient id="ap-island" cx="50%" cy="50%" r="50%">
            <stop
              offset="0%"
              stopColor="var(--color-accent)"
              stopOpacity="0.07"
            />
            <stop
              offset="70%"
              stopColor="var(--color-accent)"
              stopOpacity="0.035"
            />
            <stop
              offset="100%"
              stopColor="var(--color-accent)"
              stopOpacity="0"
            />
          </radialGradient>
        </defs>
        <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
          <g className="ap-islands" aria-hidden="true">
            {islands.map((c) => (
              <g key={c.id} opacity={selectedId || playing ? 0.35 : 1}>
                <circle
                  cx={c.x}
                  cy={c.y}
                  r={c.r + 34 * u}
                  fill="url(#ap-island)"
                  className="ap-island"
                  strokeWidth={1 * sc}
                />
              </g>
            ))}
          </g>
          <g className="ap-edges">
            {shownEdges.map((e) => {
              const a = pos(e.source),
                b = pos(e.target);
              const active =
                focusId !== null &&
                (e.source === focusId || e.target === focusId);
              const onTrail =
                playing && trailSet.has(e.source) && trailSet.has(e.target);
              const dim = (selectedId && !active) || (playing && !onTrail);
              return (
                <path
                  key={e.id}
                  d={curve(a, b, e.id)}
                  fill="none"
                  className={
                    "ap-edge" +
                    (e.kind === "inferred" ? " is-inferred" : "") +
                    (!reducedMotion && (active || e.kind === "inferred")
                      ? " ap-flow"
                      : "")
                  }
                  stroke={
                    e.kind === "inferred" ? INFERRED[mode] : OBSERVED[mode]
                  }
                  strokeWidth={
                    (active ? 2 : 1.1) *
                    sc *
                    Math.min(2, 1 + Math.log2(e.count) * 0.3)
                  }
                  strokeDasharray={
                    e.kind === "inferred"
                      ? `${5 * sc} ${4 * sc}`
                      : !reducedMotion
                        ? `${6 * sc} ${5 * sc}`
                        : undefined
                  }
                  opacity={dim ? 0.07 : active ? 0.95 : 0.42}
                >
                  <title>
                    {e.kind === "inferred" ? "AI-inferred: " : "Observed: "}
                    {e.relation.replace(/_/g, " ")}
                  </title>
                </path>
              );
            })}
            {selectedId &&
              shownEdges
                .filter(
                  (e) =>
                    e.kind === "inferred" &&
                    (e.source === selectedId || e.target === selectedId),
                )
                .slice(0, 8)
                .map((e) => {
                  const c = bend(pos(e.source), pos(e.target), e.id);
                  return (
                    <text
                      key={"l" + e.id}
                      className="ap-edge-label"
                      x={c.x}
                      y={c.y}
                      fontSize={10.5 * sc}
                      strokeWidth={3 * sc}
                      fill={INFERRED[mode]}
                      textAnchor="middle"
                    >
                      AI-inferred
                    </text>
                  );
                })}
          </g>
          {trail.length > 1 && (
            <g className="ap-trail">
              {trail.slice(1).map((id, i) => {
                const a = pos(trail[i]),
                  b = pos(id);
                const newest = i === trail.length - 2;
                return (
                  <path
                    key={trail[i] + ">" + id + i}
                    ref={newest ? segRef : undefined}
                    d={curve(a, b, trail[i] + id, 0.1)}
                    pathLength={1}
                    strokeDasharray={newest ? "1 1" : undefined}
                    stroke={pulseColor}
                    strokeWidth={2.8 * sc}
                    fill="none"
                    strokeLinecap="round"
                    markerEnd="url(#ap-arrow)"
                  />
                );
              })}
            </g>
          )}
          <g className="ap-nodes">
            {shownNodes.map((n) => {
              const p = pos(n.id);
              const r = nodeR(n);
              const Icon = ICON[n.type];
              const isSel = n.id === selectedId;
              const isHi = n.id === highlightId;
              const isActive = n.id === playhead?.nodeId || stepSet.has(n.id);
              const dim = isDim(n.id);
              const color = nodeColor(n, mode);
              const more = folded.get(n.id) ?? 0;
              const label = labelled.has(n.id);
              return (
                <g
                  key={n.id}
                  data-node={n.id}
                  className={
                    "ap-node" +
                    (isActive ? " is-active" : "") +
                    (isSel ? " is-selected" : "") +
                    (dim ? " is-dim" : "")
                  }
                  transform={`translate(${p.x} ${p.y})`}
                  tabIndex={0}
                  role="button"
                  aria-pressed={isSel}
                  aria-label={`${TYPE_NAME[n.type]}: ${n.label}${n.severity ? `, ${n.severity} severity` : ""}${shared.has(n.id) ? ", seen in multiple cases" : ""}${more ? `, ${more} more linked entities folded` : ""}`}
                  onKeyDown={(ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                      ev.preventDefault();
                      onSelect(isSel ? null : n.id);
                    }
                  }}
                  onPointerEnter={(ev) => {
                    const rect = wrapRef.current?.getBoundingClientRect();
                    if (rect)
                      setHover({
                        id: n.id,
                        x: ev.clientX - rect.left,
                        y: ev.clientY - rect.top,
                      });
                  }}
                  onPointerLeave={() => setHover(null)}
                >
                  <g className="ap-node-inner">
                    {isActive && (
                      <circle
                        className="ap-halo"
                        r={r + 10 * sc}
                        fill={pulseColor}
                      />
                    )}
                    {n.severity === "critical" &&
                      (n.type === "case" || n.type === "host") &&
                      !dim && (
                        <circle
                          className="ap-crit"
                          r={r + 3 * sc}
                          fill="none"
                          stroke={color}
                          strokeWidth={1.4 * sc}
                        />
                      )}
                    {shared.has(n.id) && (
                      <circle
                        r={r + 4.5 * sc}
                        fill="none"
                        className="ap-ring"
                        strokeWidth={1.5 * sc}
                        strokeDasharray={`${2.5 * sc} ${2 * sc}`}
                      />
                    )}
                    <Shape type={n.type} r={r} color={color} />
                    <g
                      transform={`translate(${-r * 0.52} ${-r * 0.52})`}
                      className="ap-icon"
                      pointerEvents="none"
                    >
                      <Icon
                        width={r * 1.04}
                        height={r * 1.04}
                        strokeWidth={2.3}
                      />
                    </g>
                    {(isSel || isHi) && (
                      <circle
                        r={r + 7.5 * sc}
                        fill="none"
                        className="ap-focus"
                        strokeWidth={2 * sc}
                      />
                    )}
                    {more > 0 && (
                      <g
                        transform={`translate(${r * 0.8} ${-r * 0.8})`}
                        className="ap-more"
                        pointerEvents="none"
                      >
                        <rect
                          x={-1 * sc}
                          y={-7 * sc}
                          width={(String(more).length * 6 + 13) * sc}
                          height={14 * sc}
                          rx={7 * sc}
                        />
                        <text x={5 * sc} y={3.6 * sc} fontSize={9.5 * sc}>
                          +{more}
                        </text>
                      </g>
                    )}
                  </g>
                  {label && (
                    <text
                      className={
                        "ap-label" + (isSel || isActive ? " is-strong" : "")
                      }
                      y={r + 14 * sc}
                      fontSize={11.5 * sc}
                      strokeWidth={3.2 * sc}
                      textAnchor="middle"
                    >
                      {short(n.label)}
                    </text>
                  )}
                </g>
              );
            })}
          </g>
          {playhead?.nodeId && (
            <circle
              ref={pulseRef}
              className="ap-pulse"
              cx={from?.x ?? 0}
              cy={from?.y ?? 0}
              r={5.5 * sc}
              fill={pulseColor}
              stroke="#070B12"
              strokeWidth={1.4 * sc}
            />
          )}
        </g>
      </svg>
      <div className="ap-zoom" role="group" aria-label="Zoom">
        <button type="button" onClick={() => zoomBy(1.3)} aria-label="Zoom in">
          <Plus size={15} />
        </button>
        <button
          type="button"
          onClick={() => zoomBy(0.77)}
          aria-label="Zoom out"
        >
          <Minus size={15} />
        </button>
        <button
          type="button"
          onClick={() => animateView({ k: 1, x: 0, y: 0 })}
          aria-label="Fit graph"
        >
          <Maximize2 size={14} />
        </button>
      </div>
      {hiddenIds.size > 0 && (
        <p className="ap-fold-note" aria-live="polite">
          {hiddenIds.size} single-link entities folded into <b>+N</b> badges ·
          select a node to unfold
        </p>
      )}
      {hovered && hover && (
        <div
          className="ap-tooltip"
          style={{
            left: Math.min(hover.x + 14, size.w - 230),
            top: hover.y + 12,
          }}
          role="tooltip"
        >
          <span className="ap-tooltip-type">
            <i
              style={{ background: nodeColor(hovered, mode) }}
              aria-hidden="true"
            />
            {TYPE_NAME[hovered.type]}
            {hovered.tactic
              ? ` · ${TACTIC_LABEL[hovered.tactic] ?? hovered.tactic}`
              : ""}
          </span>
          <b>{hovered.label}</b>
          <span>
            {hovered.caseIds.length} case
            {hovered.caseIds.length === 1 ? "" : "s"} ·{" "}
            {degree.get(hovered.id) ?? 0} links
            {hovered.severity ? ` · ${hovered.severity}` : ""}
            {folded.get(hovered.id)
              ? ` · +${folded.get(hovered.id)} folded`
              : ""}
          </span>
        </div>
      )}
    </div>
  );
}

function Shape({
  type,
  r,
  color,
}: {
  type: NodeType;
  r: number;
  color: string;
}) {
  if (type === "case")
    return (
      <rect
        x={-r}
        y={-r}
        width={r * 2}
        height={r * 2}
        rx={r * 0.32}
        fill={color}
        className="ap-shape"
      />
    );
  if (type === "technique")
    return (
      <rect
        x={-r * 0.8}
        y={-r * 0.8}
        width={r * 1.6}
        height={r * 1.6}
        rx={r * 0.16}
        transform="rotate(45)"
        fill={color}
        className="ap-shape"
      />
    );
  if (type === "host") {
    const pts = Array.from({ length: 6 }, (_, i) => {
      const a = (Math.PI / 3) * i + Math.PI / 6;
      return `${Math.cos(a) * r * 1.08},${Math.sin(a) * r * 1.08}`;
    }).join(" ");
    return (
      <polygon
        points={pts}
        fill={color}
        className="ap-shape"
        strokeLinejoin="round"
      />
    );
  }
  return <circle r={r} fill={color} className="ap-shape" />;
}
