import { api } from "../api";

export type NodeType =
  "case" | "host" | "user" | "ip" | "domain" | "process" | "file" | "technique";
export type Severity = "critical" | "high" | "medium" | "low";

export type GraphNode = {
  id: string;
  type: NodeType;
  label: string;
  severity: Severity | null;
  caseIds: string[];
  count: number;
  firstSeen: string | null;
  lastSeen: string | null;
  /** ATT&CK tactic for technique nodes (absent on older API responses). */
  tactic?: string | null;
};
export type GraphEdge = {
  id: string;
  source: string;
  target: string;
  kind: "observed" | "inferred";
  relation: string;
  caseIds: string[];
  evidenceIds: string[];
  count: number;
};
export type PathStep = {
  at: string | null;
  nodeId: string;
  label: string;
  kind: string;
  techniques: string[];
  evidenceId: string | null;
  /** Furthest ATT&CK tactic the step evidences; absent on older API responses. */
  tactic?: string | null;
  /** Every entity the step touched (first one is nodeId); absent on older API responses. */
  nodeIds?: string[];
};
export type AttackPathRecord = {
  caseId: string;
  title: string;
  severity: Severity;
  status: string;
  steps: PathStep[];
};
export type AttackGraph = {
  generatedAt: string;
  periodDays: number | null;
  caseId: string | null;
  nodes: GraphNode[];
  edges: GraphEdge[];
  paths: AttackPathRecord[];
  sharedNodeIds: string[];
  stats: {
    cases: number;
    nodes: number;
    edges: number;
    observedEdges: number;
    inferredEdges: number;
  };
  truncated: boolean;
  legend: { observed: string; inferred: string };
  tactics?: string[];
};

export const TACTIC_ORDER = [
  "reconnaissance",
  "resource-development",
  "initial-access",
  "execution",
  "persistence",
  "privilege-escalation",
  "defense-evasion",
  "credential-access",
  "discovery",
  "lateral-movement",
  "collection",
  "command-and-control",
  "exfiltration",
  "impact",
] as const;
export const TACTIC_LABEL: Record<string, string> = {
  reconnaissance: "Reconnaissance",
  "resource-development": "Resource development",
  "initial-access": "Initial access",
  execution: "Execution",
  persistence: "Persistence",
  "privilege-escalation": "Privilege escalation",
  "defense-evasion": "Defense evasion",
  "credential-access": "Credential access",
  discovery: "Discovery",
  "lateral-movement": "Lateral movement",
  collection: "Collection",
  "command-and-control": "Command and control",
  exfiltration: "Exfiltration",
  impact: "Impact",
};
export const TACTIC_SHORT: Record<string, string> = {
  reconnaissance: "Recon",
  "resource-development": "Resource dev",
  "initial-access": "Initial access",
  execution: "Execution",
  persistence: "Persistence",
  "privilege-escalation": "Priv. esc.",
  "defense-evasion": "Evasion",
  "credential-access": "Credentials",
  discovery: "Discovery",
  "lateral-movement": "Lateral mvmt",
  collection: "Collection",
  "command-and-control": "C2",
  exfiltration: "Exfiltration",
  impact: "Impact",
};

export type StoryColumn = {
  key: string;
  label: string;
  /** 1-based kill-chain position, or null for detection / untagged activity. */
  stage: number | null;
  steps: { step: PathStep; index: number }[];
};

/** Group a time-ordered traversal into kill-chain columns: consecutive steps with the same tactic share a column. */
export function storyColumns(steps: PathStep[]): StoryColumn[] {
  const cols: StoryColumn[] = [];
  steps.forEach((step, index) => {
    const tactic = step.tactic ?? null;
    const key = tactic ?? (index === 0 && step.kind === "alert" && !step.evidenceId ? "detection" : "activity");
    const last = cols[cols.length - 1];
    if (last && last.key === key) {
      last.steps.push({ step, index });
      return;
    }
    const pos = tactic ? TACTIC_ORDER.indexOf(tactic as (typeof TACTIC_ORDER)[number]) : -1;
    cols.push({
      key,
      label: tactic ? (TACTIC_LABEL[tactic] ?? tactic) : key === "detection" ? "Detection" : "Observed activity",
      stage: pos >= 0 ? pos + 1 : null,
      steps: [{ step, index }],
    });
  });
  return cols;
}

/** Entities a step touched, falling back to its primary node on older API responses. */
export function stepNodes(step: PathStep) {
  return step.nodeIds?.length ? step.nodeIds : [step.nodeId];
}

export function fetchGraph(days: number, caseId: string | null) {
  const args = new URLSearchParams(
    caseId ? { caseId } : { days: String(days) },
  );
  return api<AttackGraph>("/attack-graph?" + args.toString());
}

export const NODE_TYPES: NodeType[] = [
  "case",
  "host",
  "user",
  "ip",
  "domain",
  "process",
  "file",
  "technique",
];
export const TYPE_LABEL: Record<NodeType, string> = {
  case: "Cases",
  host: "Hosts",
  user: "Users",
  ip: "IP addresses",
  domain: "Domains",
  process: "Processes",
  file: "Files",
  technique: "ATT&CK techniques",
};

/* Categorical slots in fixed order (validated: CVD + normal-vision pass in both modes).
   Case and host nodes are coloured by severity instead (status palette). */
const CATEGORICAL = {
  light: {
    user: "#257de0",
    ip: "#f47230",
    domain: "#00b894",
    process: "#f2a600",
    file: "#ee7fac",
    technique: "#008a17",
  },
  dark: {
    user: "#338ced",
    ip: "#e76624",
    domain: "#00a888",
    process: "#d28e05",
    file: "#e24d8b",
    technique: "#0aac23",
  },
} as const;
const SEVERITY = {
  light: {
    critical: "#dc3c3d",
    high: "#f18a59",
    medium: "#fbb315",
    low: "#6b8bb3",
  },
  dark: {
    critical: "#e5484d",
    high: "#f18a59",
    medium: "#fbb315",
    low: "#7f9cc4",
  },
} as const;
export const NEUTRAL = { light: "#8a94a6", dark: "#7c879a" } as const;
export const INFERRED = { light: "#6a4ce2", dark: "#9887ef" } as const;
export const OBSERVED = { light: "#7b8494", dark: "#5f6b80" } as const;
export const PULSE = { light: "#1f6feb", dark: "#7cc4ff" } as const;

export type Mode = "light" | "dark";
export function currentMode(): Mode {
  return typeof document !== "undefined" &&
    document.documentElement.dataset.theme === "light"
    ? "light"
    : "dark";
}

export function nodeColor(n: Pick<GraphNode, "type" | "severity">, mode: Mode) {
  if (n.type === "case" || n.type === "host")
    return n.severity ? SEVERITY[mode][n.severity] : NEUTRAL[mode];
  return CATEGORICAL[mode][n.type];
}
export function severityColor(s: Severity, mode: Mode) {
  return SEVERITY[mode][s];
}

export type Filters = {
  types: Set<NodeType>;
  showInferred: boolean;
  sharedOnly: boolean;
};

/** Apply UI filters. Edges survive only when both ends survive. */
export function filterGraph(g: AttackGraph, f: Filters) {
  const shared = new Set(g.sharedNodeIds);
  let nodes = g.nodes.filter((n) => f.types.has(n.type));
  let edges = g.edges.filter((e) => f.showInferred || e.kind === "observed");
  if (f.sharedOnly) {
    const seeds = new Set(
      nodes.filter((n) => shared.has(n.id)).map((n) => n.id),
    );
    const keep = new Set(seeds);
    for (const e of edges) {
      if (seeds.has(e.target) || seeds.has(e.source)) {
        keep.add(e.source);
        keep.add(e.target);
      }
    }
    nodes = nodes.filter((n) => keep.has(n.id));
  }
  const ids = new Set(nodes.map((n) => n.id));
  edges = edges.filter((e) => ids.has(e.source) && ids.has(e.target));
  return { nodes, edges, shared };
}

export function degreeMap(edges: GraphEdge[]) {
  const d = new Map<string, number>();
  for (const e of edges) {
    d.set(e.source, (d.get(e.source) ?? 0) + 1);
    d.set(e.target, (d.get(e.target) ?? 0) + 1);
  }
  return d;
}

export function neighbors(id: string, edges: GraphEdge[]) {
  return edges.filter((e) => e.source === id || e.target === id);
}

/** Steps in time order with consecutive duplicates removed (the traversal sequence). */
export function traversal(path: AttackPathRecord | undefined) {
  if (!path) return [] as PathStep[];
  const steps = [...path.steps].sort((a, b) =>
    (a.at ?? "").localeCompare(b.at ?? ""),
  );
  return steps.filter(
    (s, i) =>
      i === 0 ||
      s.nodeId !== steps[i - 1].nodeId ||
      s.label !== steps[i - 1].label,
  );
}

export function when(iso: string | null) {
  if (!iso) return "Not recorded";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? "Not recorded"
    : d.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
}

export const RELATION_LABEL: Record<string, string> = {
  case_entity: "Alerted entity",
  observed_with: "Observed in evidence",
  technique_observed: "Technique in source mapping",
  ai_affected_asset: "AI-inferred affected asset",
  ai_technique: "AI-inferred technique",
};

export const TYPE_NAME: Record<NodeType, string> = {
  case: "Case",
  host: "Host",
  user: "User",
  ip: "IP address",
  domain: "Domain",
  process: "Process",
  file: "File",
  technique: "ATT&CK technique",
};
