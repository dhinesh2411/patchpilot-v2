import { describe, it, expect } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { layout, bounds, bend, placeLabels } from "../src/attack/layout";
import { Story } from "../src/attack/Story";
import {
  NODE_TYPES,
  filterGraph,
  nodeColor,
  stepNodes,
  storyColumns,
  traversal,
  when,
  type AttackGraph,
  type AttackPathRecord,
} from "../src/attack/types";
import {
  AttackPath,
  DetailPanel,
  EmptyState,
  Legend,
  LoadingState,
  MiniLegend,
  Playback,
  StepList,
  TableView,
  defaultPath,
} from "../src/AttackPath";
import { Graph2D, clusterKeys, foldableLeaves } from "../src/attack/Graph2D";

const node = (
  id: string,
  type: AttackGraph["nodes"][number]["type"],
  caseIds = ["c1"],
  severity: "critical" | "high" | null = null,
) => ({
  id,
  type,
  label: id.split(":")[1],
  severity,
  caseIds,
  count: 1,
  firstSeen: "2026-12-01T10:00:00Z",
  lastSeen: "2026-12-02T10:00:00Z",
});

const graph: AttackGraph = {
  generatedAt: "2026-12-10T00:00:00Z",
  periodDays: 7,
  caseId: null,
  nodes: [
    node("case:c1", "case", ["c1"], "critical"),
    node("host:fin-ws-042", "host", ["c1"], "critical"),
    node("ip:203.0.113.50", "ip", ["c1", "c2"]),
    node("user:jdoe", "user", ["c1"]),
    node("technique:t1003", "technique", ["c1"]),
    node("host:fin-fs-001", "host", ["c1"]),
  ],
  edges: [
    {
      id: "e1",
      source: "case:c1",
      target: "host:fin-ws-042",
      kind: "observed",
      relation: "case_entity",
      caseIds: ["c1"],
      evidenceIds: [],
      count: 1,
    },
    {
      id: "e2",
      source: "host:fin-ws-042",
      target: "ip:203.0.113.50",
      kind: "observed",
      relation: "observed_with",
      caseIds: ["c1"],
      evidenceIds: ["ev-1"],
      count: 1,
    },
    {
      id: "e3",
      source: "host:fin-ws-042",
      target: "user:jdoe",
      kind: "observed",
      relation: "observed_with",
      caseIds: ["c1"],
      evidenceIds: ["ev-1"],
      count: 1,
    },
    {
      id: "e4",
      source: "host:fin-ws-042",
      target: "technique:t1003",
      kind: "observed",
      relation: "technique_observed",
      caseIds: ["c1"],
      evidenceIds: ["ev-2"],
      count: 1,
    },
    {
      id: "e5",
      source: "case:c1",
      target: "host:fin-fs-001",
      kind: "inferred",
      relation: "ai_affected_asset",
      caseIds: ["c1"],
      evidenceIds: [],
      count: 1,
    },
  ],
  paths: [
    {
      caseId: "c1",
      title: "Credential dumping on FIN-WS-042",
      severity: "critical",
      status: "escalated",
      steps: [
        {
          at: "2026-12-01T10:05:00Z",
          nodeId: "ip:203.0.113.50",
          label: "Beacon to 203.0.113.50",
          kind: "alert",
          techniques: ["T1003"],
          evidenceId: "ev-2",
        },
        {
          at: "2026-12-01T10:00:00Z",
          nodeId: "host:fin-ws-042",
          label: "Alert on FIN-WS-042",
          kind: "alert",
          techniques: [],
          evidenceId: null,
        },
        {
          at: "2026-12-01T10:05:00Z",
          nodeId: "ip:203.0.113.50",
          label: "Beacon to 203.0.113.50",
          kind: "alert",
          techniques: ["T1003"],
          evidenceId: "ev-2",
        },
      ],
    },
  ],
  sharedNodeIds: ["ip:203.0.113.50"],
  stats: { cases: 1, nodes: 6, edges: 5, observedEdges: 4, inferredEdges: 1 },
  truncated: false,
  legend: {
    observed: "Relationship recorded in evidence.",
    inferred: "Relationship proposed by AI; not confirmed.",
  },
};
const all = {
  types: new Set(NODE_TYPES),
  showInferred: true,
  sharedOnly: false,
};

describe("attack graph filtering", () => {
  it("drops inferred edges when the toggle is off", () => {
    const f = filterGraph(graph, { ...all, showInferred: false });
    expect(f.edges.map((e) => e.id)).toEqual(["e1", "e2", "e3", "e4"]);
    expect(f.nodes).toHaveLength(6);
  });
  it("removes edges whose endpoint type is filtered out", () => {
    const types = new Set(NODE_TYPES.filter((t) => t !== "technique"));
    const f = filterGraph(graph, { ...all, types });
    expect(f.nodes.some((n) => n.type === "technique")).toBe(false);
    expect(f.edges.some((e) => e.id === "e4")).toBe(false);
  });
  it("keeps shared entities and their direct neighbours only", () => {
    const f = filterGraph(graph, { ...all, sharedOnly: true });
    expect(f.nodes.map((n) => n.id).sort()).toEqual([
      "host:fin-ws-042",
      "ip:203.0.113.50",
    ]);
    expect(f.edges.map((e) => e.id)).toEqual(["e2"]);
  });
});

describe("traversal", () => {
  it("orders steps by time and drops consecutive duplicates", () => {
    const s = traversal(graph.paths[0]);
    expect(s.map((x) => x.nodeId)).toEqual([
      "host:fin-ws-042",
      "ip:203.0.113.50",
    ]);
    expect(traversal(undefined)).toEqual([]);
  });
  it("picks the most severe path with the most steps by default", () => {
    const low: AttackPathRecord = {
      ...graph.paths[0],
      caseId: "c9",
      severity: "low",
      steps: [...graph.paths[0].steps, ...graph.paths[0].steps],
    };
    expect(defaultPath([low, graph.paths[0]]).caseId).toBe("c1");
  });
  it("labels missing timestamps honestly", () => {
    expect(when(null)).toBe("Not recorded");
    expect(when("not a date")).toBe("Not recorded");
  });
});

describe("layout", () => {
  const ids = graph.nodes.map((n) => n.id);
  it("is deterministic and finite", () => {
    const a = layout(ids, graph.edges, 2, { iterations: 60 });
    const b = layout(ids, graph.edges, 2, { iterations: 60 });
    expect([...a.values()]).toEqual([...b.values()]);
    for (const p of a.values()) {
      expect(Number.isFinite(p.x) && Number.isFinite(p.y)).toBe(true);
      expect(p.z).toBe(0);
    }
  });
  it("spreads nodes in 3D and separates them", () => {
    const p = [...layout(ids, graph.edges, 3, { iterations: 80 }).values()];
    expect(p.some((v) => v.z !== 0)).toBe(true);
    for (let i = 0; i < p.length; i++)
      for (let j = i + 1; j < p.length; j++)
        expect(
          Math.hypot(p[i].x - p[j].x, p[i].y - p[j].y, p[i].z - p[j].z),
        ).toBeGreaterThan(5);
  });
  it("computes padded bounds with an empty fallback", () => {
    expect(
      bounds(
        [
          { x: 0, y: 0, z: 0 },
          { x: 10, y: 20, z: 0 },
        ],
        5,
      ),
    ).toEqual({ x: -5, y: -5, w: 20, h: 30 });
    expect(bounds([])).toEqual({ x: -100, y: -100, w: 200, h: 200 });
  });
});

describe("colours", () => {
  it("colours case and host nodes by severity and others by type, per theme", () => {
    expect(nodeColor({ type: "host", severity: "critical" }, "dark")).toBe(
      "#e5484d",
    );
    expect(nodeColor({ type: "case", severity: null }, "light")).toBe(
      "#8a94a6",
    );
    expect(nodeColor({ type: "user", severity: "critical" }, "light")).toBe(
      "#257de0",
    );
    expect(nodeColor({ type: "technique", severity: null }, "dark")).not.toBe(
      nodeColor({ type: "technique", severity: null }, "light"),
    );
  });
});

describe("attack path rendering", () => {
  it("renders loading and empty states", () => {
    expect(renderToStaticMarkup(createElement(LoadingState))).toContain(
      "Loading attack graph",
    );
    expect(renderToStaticMarkup(createElement(EmptyState))).toContain(
      "No attack activity in this period",
    );
  });
  it("renders the page shell with controls before data arrives", () => {
    const html = renderToStaticMarkup(
      createElement(
        QueryClientProvider,
        { client: new QueryClient() },
        createElement(AttackPath),
      ),
    );
    for (const text of [
      "Attack paths",
      "Last 30 days",
      "Story",
      "Network 2D",
      "Find entity",
      "Loading attack graph",
    ])
      expect(html).toContain(text);
  });
  it("renders the legend with the API's wording and both link kinds", () => {
    const html = renderToStaticMarkup(
      createElement(Legend, { graph, mode: "dark" }),
    );
    expect(html).toContain("AI-inferred");
    expect(html).toContain(graph.legend.inferred);
    expect(html).toContain("stroke-dasharray");
  });
  it("renders keyboard-focusable nodes with dashed inferred edges in 2D", () => {
    const html = renderToStaticMarkup(
      createElement(Graph2D, {
        nodes: graph.nodes,
        edges: graph.edges,
        shared: new Set(graph.sharedNodeIds),
        selectedId: null,
        highlightId: null,
        playhead: null,
        mode: "light",
        reducedMotion: true,
        collapse: false,
        onSelect: () => {},
      }),
    );
    expect(html.match(/tabindex="0"/g)).toHaveLength(6);
    expect(html).toContain("seen in multiple cases");
    /* one dashed AI-inferred edge plus the dashed shared-entity ring */
    expect(html.match(/stroke-dasharray/g)).toHaveLength(2);
    expect(html).toContain("<polygon");
  });
  it("folds single-link leaves into a +N badge on their parent", () => {
    const html = renderToStaticMarkup(
      createElement(Graph2D, {
        nodes: graph.nodes,
        edges: graph.edges,
        shared: new Set(graph.sharedNodeIds),
        selectedId: null,
        highlightId: null,
        playhead: null,
        mode: "dark",
        reducedMotion: true,
        onSelect: () => {},
      }),
    );
    /* user:jdoe is a single-link leaf of the host; the shared IP stays visible */
    expect(html.match(/tabindex="0"/g)).toHaveLength(5);
    expect(html).toContain("+1");
    expect(html).toContain("1 more linked entities folded");
    expect(html).not.toContain("User: jdoe");
  });
  it("renders the table view, steps, playback and detail panel", () => {
    const table = renderToStaticMarkup(
      createElement(TableView, {
        graph,
        nodes: graph.nodes,
        edges: graph.edges,
        onSelect: () => {},
      }),
    );
    expect(table).toContain("AI-inferred affected asset");
    expect(table).toContain("Links (5 of 5)");
    const steps = renderToStaticMarkup(
      createElement(StepList, {
        path: graph.paths[0],
        steps: traversal(graph.paths[0]),
        index: 1,
        onPick: () => {},
      }),
    );
    expect(steps).toContain('aria-current="step"');
    expect(steps).toContain("T1003");
    expect(steps).toContain('href="#/cases/c1"');
    const noop = () => {};
    const reduced = renderToStaticMarkup(
      createElement(Playback, {
        paths: graph.paths,
        path: graph.paths[0],
        steps: traversal(graph.paths[0]),
        index: -1,
        playing: false,
        reducedMotion: true,
        onPath: noop,
        onPlay: noop,
        onPause: noop,
        onStep: noop,
        onReset: noop,
      }),
    );
    expect(reduced).not.toContain(">Play<");
    expect(reduced).toContain("Next step");
    const detail = renderToStaticMarkup(
      createElement(DetailPanel, {
        node: graph.nodes[1],
        graph,
        mode: "dark",
        onSelect: noop,
      }),
    );
    expect(detail).toContain("ev-1");
    expect(detail).toContain("Connected entities (4)");
  });
});


describe("story and layout helpers", () => {
  const step = (over: Partial<AttackPathRecord["steps"][number]>) => ({
    at: "2026-12-01T10:00:00Z",
    nodeId: "host:a",
    label: "x",
    kind: "alert",
    techniques: [],
    evidenceId: "e",
    ...over,
  });
  it("groups consecutive steps into kill-chain columns", () => {
    const cols = storyColumns([
      step({ evidenceId: null }),
      step({ tactic: "execution" }),
      step({ tactic: "execution" }),
      step({ tactic: "credential-access" }),
      step({}),
    ]);
    expect(cols.map((c) => [c.key, c.stage, c.steps.length])).toEqual([
      ["detection", null, 1],
      ["execution", 4, 2],
      ["credential-access", 8, 1],
      ["activity", null, 1],
    ]);
    expect(cols[2].label).toBe("Credential access");
  });
  it("falls back to the primary node for older responses", () => {
    expect(stepNodes(step({ nodeId: "ip:1" }))).toEqual(["ip:1"]);
    expect(stepNodes(step({ nodeIds: ["a", "b"] }))).toEqual(["a", "b"]);
  });
  it("places labels greedily without overlap and respects obstacles", () => {
    const keep = placeLabels(
      [
        { id: "a", x: 0, y: 0, w: 40, h: 10 },
        { id: "b", x: 10, y: 4, w: 40, h: 10 },
        { id: "c", x: 100, y: 0, w: 40, h: 10 },
        { id: "d", x: 300, y: 0, w: 40, h: 10 },
      ],
      Infinity,
      [{ id: "o", x: 300, y: -5, w: 10, h: 10 }],
    );
    expect([...keep]).toEqual(["a", "c"]);
    expect(placeLabels([{ id: "a", x: 0, y: 0, w: 1, h: 1 }, { id: "b", x: 9, y: 9, w: 1, h: 1 }], 1).size).toBe(1);
  });
  it("bends edges to a stable side", () => {
    const a = { x: 0, y: 0, z: 0 },
      b = { x: 100, y: 0, z: 0 };
    const c = bend(a, b, "e1");
    expect(c.x).toBe(50);
    expect(Math.abs(c.y)).toBeCloseTo(14);
    expect(bend(a, b, "e1")).toEqual(c);
  });
  it("clusters entities by alerted host and keeps cross-host entities free", () => {
    const g = clusterKeys(graph.nodes, graph.edges);
    expect(g.get("case:c1")).toBe("host:fin-ws-042");
    expect(g.get("host:fin-ws-042")).toBe("host:fin-ws-042");
    expect(g.get("user:jdoe")).toBe("host:fin-ws-042");
    const leaves = foldableLeaves(graph.nodes, graph.edges, new Set(graph.sharedNodeIds));
    expect(leaves.get("user:jdoe")).toBe("host:fin-ws-042");
    expect(leaves.has("ip:203.0.113.50")).toBe(false);
  });
  it("lays out clusters deterministically", () => {
    const ids = ["a", "b", "c", "d"];
    const groups = new Map([["a", "g1"], ["b", "g1"], ["c", "g2"], ["d", "g2"]]);
    const one = layout(ids, [{ source: "a", target: "b" }], 2, { groups, iterations: 40 });
    const two = layout(ids, [{ source: "a", target: "b" }], 2, { groups, iterations: 40 });
    expect([...one.values()]).toEqual([...two.values()]);
  });
  it("renders the story with tactic columns, techniques and entity chips", () => {
    const path = {
      ...graph.paths[0],
      steps: [
        step({ evidenceId: null, nodeId: "host:fin-ws-042", nodeIds: ["host:fin-ws-042"] }),
        step({
          at: "2026-12-01T10:30:00Z",
          tactic: "credential-access",
          techniques: ["T1003"],
          nodeIds: ["user:jdoe", "ip:203.0.113.50"],
          label: "procdump.exe -ma lsass.exe",
        }),
      ],
    };
    const html = renderToStaticMarkup(
      createElement(Story, {
        path,
        steps: traversal(path),
        nodes: graph.nodes,
        index: 1,
        mode: "dark",
        reducedMotion: true,
        selectedId: null,
        onPick: () => {},
        onSelect: () => {},
      }),
    );
    expect(html).toContain("Detection");
    expect(html).toContain("Credential access");
    expect(html).toContain("T1003");
    expect(html).toContain("jdoe");
    expect(html).toContain("30 min end to end");
    expect(html).toContain("1 of 14 ATT&amp;CK tactics");
    expect(html).toContain('aria-current="step"');
  });
  it("renders the mini legend with shapes and link styles", () => {
    const html = renderToStaticMarkup(createElement(MiniLegend, { mode: "light" }));
    for (const t of ["Case", "Host", "Technique", "Observed", "AI-inferred", "Critical"])
      expect(html).toContain(t);
  });
});
