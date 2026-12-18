import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  CircleAlert,
  Cpu,
  Flame,
  GitBranch,
  KeyRound,
  Play,
  PlusCircle,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Timer,
  Upload,
  UserCheck,
  X,
  XCircle,
} from "lucide-react";
import { Notice } from "./Queue";
import { ChartCard } from "./ui/ChartCard";
import { DataTable, type Column } from "./ui/DataTable";
import { FilterChipGroup } from "./ui/FilterChipGroup";
import { PATCHPILOT_BASE, pp, ppPost } from "./patchpilot";
import "./patchmanagement.css";

/* ------------------------------------------------------------------ API types */
type PPPrio = "P0" | "P1" | "P2" | "P3";

type PPRun = {
  id: string;
  kind: string;
  status: string;
  started_at: string;
  finished_at: string | null;
  findings_total: number;
  findings_processed: number;
  verified: number;
  awaiting_approval: number;
  deferred: number;
  mitigated: number;
  failed: number;
  rolled_back: number;
  summary?: { duration_ms?: number };
};

type PPOverview = {
  generatedAt: string;
  mode: {
    execution: string;
    transport: string;
    transportMode: string;
    realTargets: number;
    hitl: string;
    note: string;
  };
  assets: {
    total: number;
    production: number;
    development: number;
    internetExposed: number;
  };
  findings: {
    total: number;
    open: number;
    verified: number;
    mitigated: number;
    awaitingApproval: number;
    deferred: number;
    rolledBack: number;
    failed: number;
    byStatus: Record<string, number>;
    kev: number;
    kevOpen: number;
    kevList: {
      id: string;
      cve: string;
      hostname: string;
      priority: string;
      riskScore: number;
    }[];
    slaBreached: number;
    slaDueSoon: number;
    slaOk: number;
    priorityOpen: Record<PPPrio, number>;
    priorityAll: Record<PPPrio, number>;
    topRisks: {
      id: string;
      cve: string;
      hostname: string;
      package: string;
      priority: string;
      riskScore: number;
    }[];
    autoEscalations: number;
  };
  risk: {
    totalRisk: number;
    openRisk: number;
    verifiedRiskReduced: number;
    reductionPct: number;
    compliancePct: number;
  };
  remediation: {
    mttrHours: number | null;
    mttrDays: number | null;
    jobs: { total: number; byStatus: Record<string, number> };
    failed: number;
    recovered: number;
  };
  agents: { total: number; byStatus: Record<string, number> };
  run: {
    activeRunId: string | null;
    autopilot: boolean;
    hitlEnabled: boolean;
    lastRun: PPRun | null;
  };
};

type PPFinding = {
  id: string;
  assetId: string;
  hostname: string;
  environment: string;
  criticality: string;
  assetOs: string | null;
  cve: string;
  title: string | null;
  severity: string | null;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  exploitAvailable: boolean;
  package: string;
  installedVersion: string | null;
  fixedVersion: string | null;
  patchAvailable: boolean;
  status: string;
  riskScore: number;
  priority: PPPrio;
  slaDue: string | null;
  slaStatus: string;
  slaHoursLeft: number | null;
  detectedAt: string | null;
  closedAt: string | null;
  decision: string | null;
  decisionReason: string | null;
  policyId: string | null;
  autonomous: boolean;
  llmPriority?: string | null;
  llmRationale?: string | null;
};

type PPJob = {
  id: string;
  status: string;
  stage: string | null;
  attempt: number;
  canary: number;
  execution_mode: string;
  duration_ms: number | null;
  error: string | null;
  output: {
    detail?: string;
    commands?: string[];
    from_version?: string;
    to_version?: string;
    already_satisfied?: boolean;
    reboot_required?: boolean;
    notes?: string;
  } | null;
  postcheck: {
    verification?: {
      name: string;
      ok: boolean;
      skipped?: boolean;
      detail: string;
    }[];
  } | null;
  rollback: {
    status?: string;
    detail?: string;
    restored_version?: string;
    commands?: string[];
  } | null;
};

type PPEvent = {
  id: number;
  ts: string;
  entityType: string;
  entityId: string | null;
  actor: string;
  action: string;
  detail: Record<string, unknown>;
};

type PPApproval = {
  id: string;
  finding_id: string;
  requested_by: string;
  reason: string | null;
  risk_score: number;
  status: string;
  created_at: string;
  decided_at: string | null;
  decided_by: string | null;
  cve?: string;
  package?: string;
  priority?: string;
  hostname?: string;
  environment?: string;
  current_risk?: number;
};

type PPDetail = PPFinding & {
  asset: {
    hostname: string;
    os: string;
    environment: string;
    criticality: string;
    owner: string | null;
    exposure: string;
  };
  vuln: {
    cve: string;
    title: string;
    description: string | null;
    cvss: number;
    severity: string;
    epss: number;
    kev: number;
    threat_actor: string;
    exploit_available: number;
  };
  risk: {
    score: number;
    priority: string;
    breakdown: { label: string; value: number; max: number }[];
    reasons: string[];
    ageDays: number;
    slaDays: number;
    slaHoursLeft: number;
    slaStatus: string;
  };
  intel: {
    available: boolean;
    eol: boolean;
    checks: { name: string; status: string; detail: string }[];
    targetVersion: string | null;
    packageManager: string | null;
    kind: string;
    rebootRequired: boolean;
    restartService: string;
    alternativeRemediation: string;
    notes: string;
    commandsPreview: string[];
  };
  policy: {
    matched: {
      id: string;
      name: string;
      min_risk_autonomous: number;
      require_approval_above_risk: number;
      reboot_allowed: number;
      max_concurrent: number;
      retry_limit: number;
      window: string;
    } | null;
    decision: string | null;
    decisionReason: string | null;
    autonomous: boolean;
    hypothetical: { decision: string; rationale: string } | null;
  };
  approval: PPApproval | null;
  llmNote?: {
    note: string;
    model?: string | null;
    source?: string | null;
    createdAt?: string | null;
  } | null;
  jobs: PPJob[];
  agents: {
    id: string;
    name: string;
    role: string;
    status: string;
    durationMs: number | null;
    result: unknown;
  }[];
  events: PPEvent[];
};

type PPPatches = {
  patches: {
    id: string;
    package: string;
    packageManager: string;
    fixedVersion: string;
    kind: string;
    rebootRequired: boolean;
    sizeMb: number;
    cves: string[];
    findingIds: string[];
    openFindings: number;
    status: string;
  }[];
  unavailable: {
    id: string;
    cve: string;
    hostname: string;
    package: string;
    altRemediation: string | null;
    status: string;
  }[];
  counts: {
    catalog: number;
    available: number;
    applied: number;
    unavailableFindings: number;
  };
};

type PPTransport = {
  mode: string;
  description: string;
  targetsFile: string;
  targetsFileExists: boolean;
  knownHosts: string;
  targets: {
    key: string;
    protocol: string;
    host: string | null;
    port: number | null;
    username: string | null;
    osFamily: string;
    secretsReady: boolean;
    missing: string[];
  }[];
};

type PPPolicies = {
  items: {
    id: string;
    name: string;
    environment: string;
    active: number;
    min_risk_autonomous: number;
    require_approval_above_risk: number;
    reboot_allowed: number;
    enforce_window: number;
    window_start: string;
    window_end: string;
    max_concurrent: number;
    max_parallel_agents: number;
    retry_limit: number;
    allow_mitigation: number;
    auto_rollback: number;
  }[];
  hitlEnabled: boolean;
};

type PPRunDetail = {
  run: PPRun;
  agents: {
    id: string;
    name: string;
    role: string;
    status: string;
    depth: number;
    durationMs: number | null;
  }[];
  messages: PPEvent[];
  agentCount: number;
  waves: { wave: string; scope: string }[];
};

type PPAudit = {
  valid: boolean;
  events: number;
  error: string | null;
  verifiedAt: string;
};

/* ------------------------------------------------------------------ helpers */
const PRIORITIES: PPPrio[] = ["P0", "P1", "P2", "P3"];
const OPEN_STATUSES = ["open", "remediating", "awaiting_approval", "deferred"];

const STATUS_LABEL: Record<string, string> = {
  open: "Open",
  awaiting_approval: "Awaiting approval",
  remediating: "Remediating",
  deferred: "Deferred",
  verified: "Verified",
  mitigated: "Mitigated",
  rolled_back: "Rolled back",
  failed: "Failed",
  pending: "Pending",
  approved: "Approved",
  rejected: "Rejected",
  succeeded: "Succeeded",
  running: "Running",
  queued: "Queued",
  retrying: "Retrying",
  spawned: "Running",
  done: "Done",
  waiting: "Waiting",
  finished: "Finished",
  breached: "SLA breached",
  due_soon: "Due soon",
  ok: "On track",
  closed: "Closed",
  available: "Available",
  applied: "Applied",
  idle: "Catalogued",
  auto_remediate: "Autonomous remediation",
  needs_approval: "Awaiting approval",
  human_approved: "Human approved",
  defer: "Deferred",
  mitigate: "Compensating mitigation",
  rejected_by_human: "Rejected by human",
};

function statusTone(
  s: string | null | undefined,
): "ok" | "warn" | "bad" | "info" | "muted" {
  const v = (s ?? "").toLowerCase();
  if (
    [
      "verified",
      "mitigated",
      "succeeded",
      "done",
      "finished",
      "approved",
      "ok",
      "applied",
      "active",
      "available",
    ].includes(v)
  )
    return "ok";
  if (
    [
      "awaiting_approval",
      "pending",
      "waiting",
      "deferred",
      "due_soon",
      "retrying",
      "queued",
    ].includes(v)
  )
    return "warn";
  if (["failed", "rolled_back", "rejected", "breached"].includes(v))
    return "bad";
  if (["spawned", "running", "remediating", "open"].includes(v)) return "info";
  return "muted";
}

function StatePill({
  status,
  label,
}: {
  status: string | null | undefined;
  label?: string;
}) {
  const tone = statusTone(status);
  return (
    <span className={`pm-pill pm-pill-${tone}`}>
      <i aria-hidden="true" />
      {label ?? STATUS_LABEL[(status ?? "").toLowerCase()] ?? status ?? "—"}
    </span>
  );
}

function Prio({ p }: { p: string }) {
  return <span className={`pm-prio pm-prio-${p.toLowerCase()}`}>{p}</span>;
}

function ago(ts: string | null | undefined) {
  if (!ts) return "—";
  const t = Date.parse(ts);
  if (Number.isNaN(t)) return "—";
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

function when(ts: string | null | undefined) {
  if (!ts) return "—";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function fmtMs(ms: number | null | undefined) {
  if (ms == null) return "—";
  return ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`;
}

function scoreTone(score: number) {
  return score >= 82
    ? "bad"
    : score >= 68
      ? "warn"
      : score >= 48
        ? "mid"
        : "info";
}

function eventBrief(e: PPEvent): string {
  const d = e.detail as Record<string, string | undefined>;
  return (
    [
      d.content,
      d.reason,
      d.detail,
      d.note,
      d.message,
      d.outcome,
      d.decision,
      d.status,
    ].find((v) => typeof v === "string" && v.trim()) ?? ""
  );
}

/* ------------------------------------------------------------------ page */
export function PatchManagement() {
  const qc = useQueryClient();
  const [drawerId, setDrawerId] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  const [priority, setPriority] = useState("");
  const [q, setQ] = useState("");
  const [runSel, setRunSel] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; bad?: boolean } | null>(
    null,
  );
  const [uploading, setUploading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [lastUpload, setLastUpload] = useState<{
    file: string;
    source: string;
    created: number;
    updated: number;
    assets: number;
    findings: string[];
  } | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [explainBusy, setExplainBusy] = useState(false);
  const [explain, setExplain] = useState<{
    text: string;
    source?: string;
    model?: string;
  } | null>(null);

  function notify(msg: string, bad = false) {
    setToast({ msg, bad });
    window.setTimeout(() => setToast(null), 5500);
  }

  const overview = useQuery({
    queryKey: ["pm-overview"],
    queryFn: () => pp<PPOverview>("/api/overview"),
    refetchInterval: 4000,
  });
  const findingsQ = useQuery({
    queryKey: ["pm-findings"],
    queryFn: () =>
      pp<{ items: PPFinding[]; total: number }>(
        "/api/findings?limit=1000&sort=priority",
      ),
    refetchInterval: 5000,
  });
  const patchesQ = useQuery({
    queryKey: ["pm-patches"],
    queryFn: () => pp<PPPatches>("/api/patches"),
    refetchInterval: 15000,
  });
  const approvalsQ = useQuery({
    queryKey: ["pm-approvals"],
    queryFn: () =>
      pp<{ items: PPApproval[]; pending: number; hitlEnabled: boolean }>(
        "/api/approvals",
      ),
    refetchInterval: 8000,
  });
  const policiesQ = useQuery({
    queryKey: ["pm-policies"],
    queryFn: () => pp<PPPolicies>("/api/policies"),
    refetchInterval: 20000,
  });
  const transportQ = useQuery({
    queryKey: ["pm-transport"],
    queryFn: () => pp<PPTransport>("/api/transport"),
    refetchInterval: 30000,
  });
  const runsQ = useQuery({
    queryKey: ["pm-runs"],
    queryFn: () => pp<{ items: PPRun[] }>("/api/runs?limit=12"),
    refetchInterval: 8000,
  });
  const auditQ = useQuery({
    queryKey: ["pm-audit"],
    queryFn: () => pp<PPAudit>("/api/audit/verify"),
    refetchInterval: 25000,
  });

  const ov = overview.data;
  const findItems = findingsQ.data?.items ?? [];
  const runId =
    runSel ?? ov?.run.lastRun?.id ?? runsQ.data?.items[0]?.id ?? null;
  const runDetailQ = useQuery({
    queryKey: ["pm-run", runId],
    queryFn: () => pp<PPRunDetail>(`/api/runs/${runId}`),
    enabled: !!runId,
    refetchInterval: ov?.run.activeRunId ? 2500 : 9000,
  });
  const detailQ = useQuery({
    queryKey: ["pm-detail", drawerId],
    queryFn: () => pp<PPDetail>(`/api/findings/${drawerId}`),
    enabled: !!drawerId,
    refetchInterval: drawerId ? 4000 : false,
  });

  const activeRun = ov?.run.activeRunId ?? null;

  // Reset the AI explanation when a different dossier is opened.
  useEffect(() => {
    setExplain(null);
  }, [drawerId]);

  async function explainFinding(fid: string) {
    setExplainBusy(true);
    try {
      const res = await ppPost<{
        ok: boolean;
        text: string;
        source?: string;
        model?: string;
        error?: string;
      }>(`/api/findings/${fid}/explain`, { actor: "aisocbench-console" });
      setExplain({ text: res.text, source: res.source, model: res.model });
      notify(`AI explanation generated (${res.source || res.model || "llm"}).`);
      refreshAll();
    } catch (e) {
      notify((e as Error).message || String(e), true);
    } finally {
      setExplainBusy(false);
    }
  }

  // Escape closes the dossier drawer.
  useEffect(() => {
    if (!drawerId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setDrawerId(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawerId]);

  function refreshAll() {
    void qc.invalidateQueries({
      predicate: (query) => String(query.queryKey[0]).startsWith("pm-"),
    });
  }

  async function act(
    key: string,
    fn: () => Promise<unknown>,
    ok: (res: unknown) => string,
  ) {
    setBusy(key);
    try {
      const res = await fn();
      notify(ok(res));
      refreshAll();
    } catch (e) {
      notify((e as Error).message || String(e), true);
    } finally {
      setBusy(null);
    }
  }

  const runAll = () =>
    act(
      "run",
      () =>
        ppPost<{ run: PPRun & { prose?: string } }>("/api/runs", {
          actor: "aisocbench-console",
        }),
      (res) =>
        (res as { run?: { prose?: string } }).run?.prose ||
        "Remediation run complete.",
    );
  const toggleAutopilot = () =>
    act(
      "auto",
      () =>
        ppPost<{ enabled: boolean }>("/api/autopilot", {
          enabled: !ov?.run.autopilot,
        }),
      (res) =>
        (res as { enabled: boolean }).enabled
          ? "Autopilot enabled — new findings are remediated automatically."
          : "Autopilot paused.",
    );
  const toggleHitl = () =>
    act(
      "hitl",
      () =>
        ppPost<{ hitlEnabled: boolean; released?: string[] }>("/api/settings", {
          hitlEnabled: !ov?.run.hitlEnabled,
          actor: "aisocbench-console",
        }),
      (res) => {
        const r = res as { hitlEnabled: boolean; released?: string[] };
        if (!r.hitlEnabled)
          return r.released?.length
            ? `Human approvals OFF — zero-HITL active. ${r.released.length} pending approval(s) auto-released and dispatched.`
            : "Human approvals OFF — zero-HITL active: fully automatic.";
        return "Human approval gate ON — policy ceilings and reboot guards route to Approvals.";
      },
    );
  const advance = (fid: string) =>
    act(
      `adv-${fid}`,
      () =>
        ppPost<{ run?: { prose?: string } }>(`/api/findings/${fid}/advance`, {
          actor: "aisocbench-console",
        }),
      (res) =>
        (res as { run?: { prose?: string } }).run?.prose ||
        `Finding ${fid} re-evaluated.`,
    );
  const decide = (approvalId: string, approve: boolean, fid: string) =>
    act(
      `dec-${approvalId}`,
      () =>
        ppPost(
          `/api/approvals/${approvalId}/${approve ? "approve" : "reject"}`,
          { actor: "aisocbench-console" },
        ),
      () =>
        approve
          ? `Approved ${fid} — remediation dispatched.`
          : `Rejected ${fid} — deferred.`,
    );

  async function uploadFile(file: File) {
    if (uploading) return;
    if (file.size > 8 * 1024 * 1024) {
      notify(
        `${file.name} is larger than 8 MB — split the report before uploading.`,
        true,
      );
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(await file.text());
    } catch {
      notify(`${file.name} is not valid JSON.`, true);
      return;
    }
    setUploading(true);
    try {
      const res = await ppPost<{
        ok: boolean;
        summary: {
          detected_source: string;
          created: number;
          updated: number;
          assets_created: number;
          finding_ids: string[];
        };
      }>("/api/lab/ingest-json", {
        filename: file.name,
        data: parsed,
        actor: "aisocbench-console",
      });
      const s = res.summary;
      setLastUpload({
        file: file.name,
        source: s.detected_source,
        created: s.created,
        updated: s.updated,
        assets: s.assets_created,
        findings: s.finding_ids ?? [],
      });
      notify(
        `Ingested ${file.name} → ${s.detected_source}: +${s.created} new finding(s), ${s.updated} updated, ${s.assets_created} new asset(s).` +
          (autopilot
            ? " Autopilot will score and remediate them automatically."
            : " Click Run remediation to process them."),
      );
      refreshAll();
    } catch (e) {
      notify((e as Error).message || String(e), true);
    } finally {
      setUploading(false);
    }
  }

  const counts = useMemo(() => {
    const c: Record<string, number> = { all: findItems.length };
    for (const f of findItems) c[f.status] = (c[f.status] ?? 0) + 1;
    return c;
  }, [findItems]);

  const filtered = useMemo(() => {
    const query = q.trim().toLowerCase();
    return findItems.filter((f) => {
      if (status === "open") {
        if (!OPEN_STATUSES.includes(f.status)) return false;
      } else if (status && f.status !== status) return false;
      if (priority && f.priority !== priority) return false;
      if (query) {
        const hay =
          `${f.id} ${f.cve} ${f.title ?? ""} ${f.hostname} ${f.package} ${f.policyId ?? ""}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });
  }, [findItems, status, priority, q]);

  const openSet = useMemo(
    () => OPEN_STATUSES.reduce((a, s) => a + (counts[s] ?? 0), 0),
    [counts],
  );

  const columns: Column<PPFinding>[] = [
    {
      key: "priority",
      header: "Priority",
      width: "86px",
      render: (f) => <Prio p={f.priority} />,
    },
    {
      key: "cve",
      header: "Vulnerability",
      render: (f) => (
        <div className="pm-cell-main">
          <button
            type="button"
            className="pm-linkbtn mono"
            onClick={() => setDrawerId(f.id)}
            title="Open remediation dossier"
          >
            {f.cve}
          </button>
          <span className="pm-tags">
            {f.kev && (
              <span className="pm-tag pm-tag-bad">
                <Flame size={11} aria-hidden="true" /> KEV
              </span>
            )}
            {f.exploitAvailable && (
              <span className="pm-tag pm-tag-warn">exploit</span>
            )}
          </span>
          <span className="pm-sub">{f.title}</span>
        </div>
      ),
    },
    {
      key: "host",
      header: "Asset",
      render: (f) => (
        <div className="pm-cell-main">
          <span className="mono pm-strong">{f.hostname}</span>
          <span className="pm-sub">
            {f.environment} · {f.criticality} criticality
          </span>
        </div>
      ),
    },
    {
      key: "package",
      header: "Package",
      render: (f) => (
        <div className="pm-cell-main">
          <span className="mono">{f.package}</span>
          <span className="pm-sub mono">
            {f.installedVersion || "?"} →{" "}
            {f.fixedVersion ? (
              <b className="pm-ok-text">{f.fixedVersion}</b>
            ) : (
              <b className="pm-bad-text">no vendor patch</b>
            )}
          </span>
        </div>
      ),
    },
    {
      key: "risk",
      header: "Risk",
      width: "132px",
      render: (f) => (
        <div className="pm-riskcell">
          <b className={`pm-tone-${scoreTone(f.riskScore)}`}>
            {Number(f.riskScore).toFixed(1)}
          </b>
          <span className="pm-bar">
            <i
              className={`pm-bar-fill pm-fill-${scoreTone(f.riskScore)}`}
              style={{ width: `${Math.min(100, f.riskScore)}%` }}
            />
          </span>
        </div>
      ),
    },
    {
      key: "sla",
      header: "SLA",
      width: "112px",
      render: (f) =>
        OPEN_STATUSES.includes(f.status) ? (
          <StatePill
            status={f.slaStatus}
            label={
              f.slaStatus === "breached"
                ? "Breached"
                : f.slaStatus === "due_soon"
                  ? "Due soon"
                  : `${Math.round(f.slaHoursLeft ?? 0)}h left`
            }
          />
        ) : (
          <span className="pm-sub">{ago(f.closedAt)}</span>
        ),
    },
    {
      key: "status",
      header: "Status",
      width: "150px",
      render: (f) => <StatePill status={f.status} />,
    },
    {
      key: "decision",
      header: "Decision",
      width: "170px",
      render: (f) => (
        <div className="pm-cell-main">
          <span className="pm-sub-strong">
            {f.decision
              ? (STATUS_LABEL[f.decision] ?? f.decision)
              : "not evaluated"}
          </span>
          {f.autonomous && (
            <span className="pm-tag pm-tag-ok">
              <KeyRound size={11} aria-hidden="true" /> zero-HITL
            </span>
          )}
        </div>
      ),
    },
    {
      key: "open",
      header: "",
      align: "end",
      width: "84px",
      render: (f) => (
        <button
          type="button"
          className="btn-ghost pm-mini-btn"
          onClick={() => setDrawerId(f.id)}
        >
          Dossier
        </button>
      ),
    },
  ];

  /* ---------------------------------------------------------------- error state */
  if (overview.error) {
    const err = overview.error as Error;
    return (
      <div className="patch-management">
        <div className="dash-head">
          <div>
            <h1>Patch Management</h1>
            <p className="muted-note">
              Autonomous vulnerability remediation — powered by PatchPilot (
              {PATCHPILOT_BASE})
            </p>
          </div>
        </div>
        <section className="panel">
          <Notice error={err} retry={() => void overview.refetch()} />
          <p className="muted-note" style={{ marginTop: "0.75rem" }}>
            PatchPilot is a separate service on port 8002. Start it with{" "}
            <code className="mono">
              patch-management\scripts\run_local.ps1 -Bind 0.0.0.0
            </code>{" "}
            and reload this page.
          </p>
        </section>
      </div>
    );
  }

  const f = ov?.findings;
  const hitl = !!ov?.run?.hitlEnabled;
  const autopilot = !!ov?.run?.autopilot;
  const realTx = ov?.mode?.execution === "real";
  const pendingApprovals =
    approvalsQ.data?.items.filter((a) => a.status === "pending") ?? [];
  const run = runDetailQ.data;
  const runAgents = run?.agents ?? [];
  const roles = new Set(runAgents.map((a) => a.role)).size;
  const audits = auditQ.data;

  return (
    <div className="patch-management">
      <div className="dash-head">
        <div>
          <h1>Patch Management</h1>
          <p className="muted-note">
            Autonomous, policy-bounded vulnerability remediation · powered by
            PatchPilot ·{" "}
            {f
              ? `${f.total} findings across ${ov?.assets.total ?? 0} assets — ${openSet} open`
              : "loading vulnerability posture…"}
          </p>
          <div className="pm-mode-row">
            <span className={`pm-chip ${hitl ? "pm-chip-warn" : "pm-chip-ok"}`}>
              <ShieldCheck size={12} aria-hidden="true" />{" "}
              {hitl ? "Human approval gate ON" : "Zero-HITL · fully automatic"}
            </span>
            <span
              className={`pm-chip ${realTx ? "pm-chip-ok" : "pm-chip-muted"}`}
              title={ov?.mode?.transport}
            >
              <Server size={12} aria-hidden="true" />{" "}
              {realTx
                ? `Real transport · ${ov?.mode.realTargets ?? 0} target(s)`
                : "Simulated demo transport"}
            </span>
            <span
              className={`pm-chip ${autopilot ? "pm-chip-ok" : "pm-chip-muted"}`}
            >
              <RotateCcw size={12} aria-hidden="true" /> Autopilot{" "}
              {autopilot ? "ON" : "OFF"}
            </span>
            {activeRun && (
              <span className="pm-chip pm-chip-info">
                <Activity size={12} aria-hidden="true" /> Orchestrating{" "}
                {activeRun}…
              </span>
            )}
            {ov?.run.lastRun && (
              <span className="pm-chip pm-chip-muted">
                <Play size={12} aria-hidden="true" /> Last run:{" "}
                {ov.run.lastRun.kind} · {ov.run.lastRun.status} ·{" "}
                {ov.run.lastRun.findings_processed}/
                {ov.run.lastRun.findings_total}
              </span>
            )}
          </div>
        </div>
        <div className="head-actions pm-actions">
          <button
            type="button"
            className="btn-ghost"
            aria-pressed={hitl}
            onClick={toggleHitl}
            disabled={busy !== null}
            title="Toggle the human approval gate (zero-HITL when off)"
          >
            <UserCheck size={14} aria-hidden="true" /> Human approvals{" "}
            {hitl ? "on" : "off"}
          </button>
          <button
            type="button"
            className="btn-ghost"
            aria-pressed={autopilot}
            onClick={toggleAutopilot}
            disabled={busy !== null}
            title="Autopilot remediates new findings automatically"
          >
            <RotateCcw size={14} aria-hidden="true" /> Autopilot{" "}
            {autopilot ? "on" : "off"}
          </button>
          <button
            type="button"
            className="btn-ghost"
            onClick={refreshAll}
            disabled={busy !== null}
            title="Refresh data"
          >
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={runAll}
            disabled={busy !== null || !!activeRun}
          >
            <Play size={14} aria-hidden="true" />{" "}
            {activeRun ? "Running…" : "Run remediation"}
          </button>
        </div>
      </div>

      {toast && (
        <div
          role="status"
          className={`pm-toast ${toast.bad ? "pm-toast-bad" : ""}`}
        >
          {toast.bad ? (
            <AlertTriangle size={14} aria-hidden="true" />
          ) : (
            <CheckCircle2 size={14} aria-hidden="true" />
          )}
          <span>{toast.msg}</span>
          <button
            type="button"
            onClick={() => setToast(null)}
            aria-label="Dismiss notification"
          >
            <X size={13} aria-hidden="true" />
          </button>
        </div>
      )}

      <section
        className={`pm-upload ${dragOver ? "pm-upload-drag" : ""}`}
        aria-label="Demo JSON ingestion"
        onDragOver={(e) => {
          e.preventDefault();
          if (!uploading) setDragOver(true);
        }}
        onDragLeave={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null))
            setDragOver(false);
        }}
        onDrop={(e) => {
          e.preventDefault();
          setDragOver(false);
          const file = e.dataTransfer.files?.[0];
          if (file) void uploadFile(file);
        }}
      >
        <span className="pm-upload-icon" aria-hidden="true">
          <Upload size={16} />
        </span>
        <div className="pm-upload-text">
          <b>Demo JSON ingestion</b>
          <span className="pm-sub">
            Upload a vulnerability JSON file or drop it here — Trivy report (raw
            or <code className="mono">{'{"asset":{…},"report":{…}}'}</code>),
            PatchPilot envelope{" "}
            <code className="mono">
              {
                '{"source":"tenable|rapid7|crowdstrike|trivy|generic","payload":…}'
              }
            </code>
            , Tenable/Rapid7/Falcon exports, or{" "}
            <code className="mono">
              {
                '{"findings":[{cve,hostname,package,installed_version,fixed_version?,cvss?}]}'
              }
            </code>
            . Findings are scored, deduplicated and (with zero-HITL + autopilot)
            remediated automatically.
          </span>
          {lastUpload && (
            <span className="pm-upload-result" role="status">
              <CheckCircle2 size={12} aria-hidden="true" /> {lastUpload.file} →
              detected <b>{lastUpload.source}</b>: +{lastUpload.created} new,{" "}
              {lastUpload.updated} updated, {lastUpload.assets} new asset(s)
              {lastUpload.findings.length > 0
                ? ` · ${lastUpload.findings.slice(0, 5).join(", ")}${lastUpload.findings.length > 5 ? "…" : ""}`
                : ""}
            </span>
          )}
        </div>
        <div className="pm-upload-actions">
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json"
            className="sr-only"
            aria-label="Choose JSON file to ingest"
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.currentTarget.value = "";
              if (file) void uploadFile(file);
            }}
          />
          <button
            type="button"
            className="btn-primary"
            onClick={() => fileInputRef.current?.click()}
            disabled={uploading || busy !== null}
          >
            <Upload size={14} aria-hidden="true" />{" "}
            {uploading ? "Ingesting…" : "Upload JSON"}
          </button>
        </div>
      </section>

      <div className="metric-rail" aria-label="Patch management summary">
        {[
          {
            label: "Open findings",
            value: f ? openSet : "—",
            sub: f
              ? `${f.priorityOpen.P0 ?? 0} P0 · ${f.priorityOpen.P1 ?? 0} P1 · ${f.kevOpen} KEV open`
              : "loading",
          },
          {
            label: "Remediated",
            value: f ? f.verified : "—",
            sub: f
              ? `${f.mitigated} mitigated · ${ov?.risk.compliancePct ?? 0}% compliance`
              : "loading",
          },
          {
            label: "Risk reduced",
            value: ov ? `${ov.risk.reductionPct}%` : "—",
            sub: ov
              ? `${ov.risk.verifiedRiskReduced} of ${ov.risk.totalRisk} risk pts retired`
              : "loading",
          },
          {
            label: hitl ? "Awaiting approval" : "Human approvals",
            value: hitl ? (f?.awaitingApproval ?? "—") : "Off",
            sub: hitl
              ? "policy-gated high-impact changes"
              : "zero-HITL — nothing waits for a human",
          },
          {
            label: "Rolled back",
            value: f ? f.rolledBack : "—",
            sub: f
              ? `${f.failed} failed · incidents get fallback plans`
              : "loading",
          },
          {
            label: "Mean time to remediate",
            value:
              ov?.remediation.mttrHours != null
                ? `${ov.remediation.mttrHours}h`
                : "—",
            sub: "closed findings · detected → verified",
          },
        ].map((m) => (
          <div key={m.label} className="metric">
            <span className="metric-label">{m.label}</span>
            <strong className="metric-value">{m.value}</strong>
            <span className="metric-sub">{m.sub}</span>
          </div>
        ))}
      </div>

      <div className="grid12 pm-charts">
        <ChartCard
          className="span-5"
          title="Open findings by priority"
          subtitle="Dynamic risk ranking — P0 requires immediate action"
        >
          <div className="pm-hbars" aria-hidden={!f}>
            {PRIORITIES.map((p) => {
              const n = f?.priorityOpen[p] ?? 0;
              const max = Math.max(
                1,
                ...PRIORITIES.map((x) => f?.priorityOpen[x] ?? 0),
              );
              return (
                <div className="pm-hbar" key={p}>
                  <Prio p={p} />
                  <span className="pm-bar pm-bar-lg">
                    <i
                      className={`pm-bar-fill pm-fill-${p === "P0" ? "bad" : p === "P1" ? "warn" : p === "P2" ? "mid" : "info"}`}
                      style={{ width: `${(n / max) * 100}%` }}
                    />
                  </span>
                  <b>{n}</b>
                </div>
              );
            })}
          </div>
          <p className="pm-foot-note">
            <Flame size={13} aria-hidden="true" /> {f?.autoEscalations ?? 0}{" "}
            finding(s) auto-escalated by threat-intel correlation (KEV / exploit
            / exposure).
          </p>
        </ChartCard>

        <ChartCard
          className="span-3"
          title="Risk posture"
          subtitle="Residual vs retired risk"
        >
          <div className="pm-ring-wrap">
            <div
              className="pm-ring"
              style={{
                background: `conic-gradient(var(--color-ok) 0 ${ov?.risk.reductionPct ?? 0}%, var(--color-warn) ${ov?.risk.reductionPct ?? 0}% 100%)`,
              }}
              role="img"
              aria-label={`Risk reduced ${ov?.risk.reductionPct ?? 0} percent`}
            >
              <span>
                <b>{ov?.risk.reductionPct ?? 0}%</b>
                <small>retired</small>
              </span>
            </div>
            <dl className="pm-legend">
              <div>
                <dt>
                  <i style={{ background: "var(--color-ok)" }} /> Verified risk
                  retired
                </dt>
                <dd>{ov?.risk.verifiedRiskReduced ?? "—"}</dd>
              </div>
              <div>
                <dt>
                  <i style={{ background: "var(--color-warn)" }} /> Open
                  residual risk
                </dt>
                <dd>{ov?.risk.openRisk ?? "—"}</dd>
              </div>
              <div>
                <dt>
                  <i style={{ background: "var(--color-rule-2)" }} /> Total
                  tracked risk
                </dt>
                <dd>{ov?.risk.totalRisk ?? "—"}</dd>
              </div>
            </dl>
          </div>
        </ChartCard>

        <ChartCard
          className="span-4"
          title="SLA & exposure"
          subtitle="Open findings against policy SLA clocks"
        >
          {(() => {
            const b = f?.slaBreached ?? 0;
            const d = f?.slaDueSoon ?? 0;
            const k = f?.slaOk ?? 0;
            const total = Math.max(1, b + d + k);
            return (
              <>
                <div className="pm-sla-bar" aria-hidden="true">
                  <i
                    style={{
                      width: `${(b / total) * 100}%`,
                      background: "var(--color-bad)",
                    }}
                  />
                  <i
                    style={{
                      width: `${(d / total) * 100}%`,
                      background: "var(--color-warn)",
                    }}
                  />
                  <i
                    style={{
                      width: `${(k / total) * 100}%`,
                      background: "var(--color-ok)",
                    }}
                  />
                </div>
                <div className="pm-sla-grid">
                  <span>
                    <i style={{ background: "var(--color-bad)" }} /> Breached{" "}
                    <b>{b}</b>
                  </span>
                  <span>
                    <i style={{ background: "var(--color-warn)" }} /> Due ≤24h{" "}
                    <b>{d}</b>
                  </span>
                  <span>
                    <i style={{ background: "var(--color-ok)" }} /> On track{" "}
                    <b>{k}</b>
                  </span>
                </div>
                <p className="pm-foot-note">
                  <Flame size={13} aria-hidden="true" /> {f?.kevOpen ?? 0} CISA
                  KEV-linked open · internet-exposed criticals get a 5-day SLA,
                  KEV 3 days.
                </p>
              </>
            );
          })()}
        </ChartCard>
      </div>

      {pendingApprovals.length > 0 && (
        <section className="pm-approvals" aria-label="Pending approvals">
          <h2>
            <ShieldAlert size={16} aria-hidden="true" /> Pending human approvals
            ({pendingApprovals.length})
          </h2>
          <div className="pm-approval-grid">
            {pendingApprovals.map((a) => (
              <article key={a.id} className="pm-approval-card">
                <div className="pm-approval-head">
                  <Prio p={a.priority ?? "P3"} />
                  <div>
                    <b className="mono">{a.cve}</b>{" "}
                    <span className="pm-sub">· {a.package}</span>
                    <div className="pm-sub">
                      {a.hostname} · {a.environment} · policy {a.requested_by}
                    </div>
                  </div>
                  <strong
                    className={`pm-tone-${scoreTone(a.current_risk ?? a.risk_score)}`}
                  >
                    {Number(a.current_risk ?? a.risk_score).toFixed(1)}
                  </strong>
                </div>
                <p className="pm-sub">
                  {a.reason || "Approval required by policy."}
                </p>
                <div className="pm-approval-actions">
                  <button
                    type="button"
                    className="btn-ghost"
                    disabled={busy !== null}
                    onClick={() => decide(a.id, false, a.finding_id)}
                  >
                    <X size={13} aria-hidden="true" /> Reject
                  </button>
                  <button
                    type="button"
                    className="btn-primary"
                    disabled={busy !== null}
                    onClick={() => decide(a.id, true, a.finding_id)}
                  >
                    <CheckCircle2 size={13} aria-hidden="true" /> Approve &amp;
                    dispatch
                  </button>
                </div>
              </article>
            ))}
          </div>
        </section>
      )}

      <section className="ui-card filters" aria-label="Finding filters">
        <FilterChipGroup
          label="Status"
          allLabel={`All ${findItems.length}`}
          value={status}
          onChange={setStatus}
          options={[
            { key: "open", label: "Open set", count: openSet },
            {
              key: "awaiting_approval",
              label: "Awaiting approval",
              count: counts.awaiting_approval ?? 0,
            },
            { key: "deferred", label: "Deferred", count: counts.deferred ?? 0 },
            { key: "verified", label: "Verified", count: counts.verified ?? 0 },
            {
              key: "mitigated",
              label: "Mitigated",
              count: counts.mitigated ?? 0,
            },
            {
              key: "rolled_back",
              label: "Rolled back",
              count: counts.rolled_back ?? 0,
            },
            { key: "failed", label: "Failed", count: counts.failed ?? 0 },
          ]}
        />
        <FilterChipGroup
          label="Priority"
          value={priority}
          onChange={setPriority}
          options={PRIORITIES.map((p) => ({
            key: p,
            label: p,
            count: findItems.filter((x) => x.priority === p).length,
          }))}
        />
        <label className="search-field">
          <Search size={16} aria-hidden="true" />
          <span className="sr-only">Search findings</span>
          <input
            type="search"
            placeholder="Search CVE, host, package, policy…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </label>
      </section>

      {findingsQ.error ? (
        <Notice
          error={findingsQ.error as Error}
          retry={() => void findingsQ.refetch()}
        />
      ) : (
        <section
          className="ui-card table-card"
          aria-label="Vulnerability findings"
        >
          <DataTable
            caption="Patch management findings"
            columns={columns}
            rows={filtered}
            rowKey={(r) => r.id}
            loading={findingsQ.isPending}
            empty="No findings match these filters."
          />
          <p className="muted-note table-foot">
            Showing {filtered.length} of {findItems.length} findings · autopilot
            remediates new findings automatically in zero-HITL mode · click a
            CVE or Dossier for evidence, policy decision, execution/verification
            checks and rollback history.
          </p>
        </section>
      )}

      <div className="grid12 pm-lower">
        <ChartCard
          className="span-7"
          title="Patch catalog"
          subtitle="Fixed builds, compatibility, supersedence and availability"
        >
          {patchesQ.data ? (
            <>
              <div className="pm-mini-rail">
                <span>
                  <b>{patchesQ.data.counts.catalog}</b> catalogued
                </span>
                <span>
                  <b>{patchesQ.data.counts.available}</b> available
                </span>
                <span>
                  <b>{patchesQ.data.counts.applied}</b> applied / verified
                </span>
                <span>
                  <b>{patchesQ.data.unavailable.length}</b> open without vendor
                  patch
                </span>
              </div>
              <div className="tablewrap pm-tablewrap">
                <table>
                  <thead>
                    <tr>
                      <th>Package</th>
                      <th>Fixed version</th>
                      <th>CVEs</th>
                      <th>Manager</th>
                      <th>Reboot</th>
                      <th>Status</th>
                      <th>Open</th>
                    </tr>
                  </thead>
                  <tbody>
                    {patchesQ.data.patches
                      .filter(
                        (p) =>
                          p.findingIds.length > 0 || p.status === "available",
                      )
                      .slice(0, 9)
                      .map((p) => (
                        <tr key={p.id}>
                          <td>
                            <code className="mono pm-code">{p.package}</code>
                          </td>
                          <td>
                            <b className="mono pm-ok-text">{p.fixedVersion}</b>
                          </td>
                          <td>
                            <span className="pm-tags">
                              {p.cves.slice(0, 3).map((c) => (
                                <span
                                  key={c}
                                  className="pm-tag pm-tag-info mono"
                                >
                                  {c}
                                </span>
                              ))}
                              {p.cves.length > 3 && (
                                <span className="pm-sub">
                                  +{p.cves.length - 3}
                                </span>
                              )}
                            </span>
                          </td>
                          <td>{p.packageManager}</td>
                          <td>
                            {p.rebootRequired ? (
                              <span className="pm-tag pm-tag-warn">reboot</span>
                            ) : (
                              "—"
                            )}
                          </td>
                          <td>
                            <StatePill status={p.status} />
                          </td>
                          <td>
                            <b>{p.openFindings}</b>
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
              {patchesQ.data.unavailable.length > 0 && (
                <div className="pm-altbox">
                  <b>
                    <ShieldCheck size={13} aria-hidden="true" /> Compensating
                    controls (no vendor patch):
                  </b>{" "}
                  {patchesQ.data.unavailable
                    .slice(0, 2)
                    .map((u) => `${u.cve} on ${u.hostname}`)
                    .join(" · ")}
                  {patchesQ.data.unavailable.length > 2
                    ? ` · +${patchesQ.data.unavailable.length - 2} more`
                    : ""}{" "}
                  — virtual patching / network restriction applied by the policy
                  engine.
                </div>
              )}
            </>
          ) : (
            <p className="muted-note">Loading patch catalog…</p>
          )}
        </ChartCard>

        <div className="span-5 pm-side">
          <ChartCard
            className="pm-runcard"
            title="Agent orchestration"
            subtitle="Self-spawning agents: supervisor → recruiter → managers → specialists"
            actions={
              <span className="pm-sub">
                <Cpu size={13} aria-hidden="true" />{" "}
                {run?.agentCount ?? ov?.agents.total ?? 0} agents
              </span>
            }
          >
            <div className="pm-runhead">
              <label className="sr-only" htmlFor="pm-run-select">
                Select run
              </label>
              <select
                id="pm-run-select"
                className="pm-select mono"
                value={runId ?? ""}
                onChange={(e) => setRunSel(e.target.value)}
              >
                {(runsQ.data?.items ?? []).map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.id} · {r.kind} · {r.status} · {r.verified} verified /{" "}
                    {r.findings_total}
                  </option>
                ))}
              </select>
              {run?.run.status && (
                <StatePill
                  status={
                    run.run.status === "finished" ? "done" : run.run.status
                  }
                  label={run.run.status === "finished" ? "Finished" : undefined}
                />
              )}
            </div>
            {run?.run ? (
              <>
                <div className="pm-runstats">
                  <div>
                    <span className="pm-k">Agents</span>
                    <b>{run.agentCount}</b>
                  </div>
                  <div>
                    <span className="pm-k">Roles</span>
                    <b>{roles}</b>
                  </div>
                  <div>
                    <span className="pm-k">Messages</span>
                    <b>{run.messages.length}</b>
                  </div>
                  <div>
                    <span className="pm-k">Duration</span>
                    <b>{fmtMs(run.run.summary?.duration_ms)}</b>
                  </div>
                  <div>
                    <span className="pm-k">Verified</span>
                    <b>{run.run.verified}</b>
                  </div>
                  <div>
                    <span className="pm-k">Rolled back</span>
                    <b>{run.run.rolled_back}</b>
                  </div>
                </div>
                <div className="pm-waveline">
                  {(run.waves ?? []).slice(0, 4).map((w) => (
                    <span key={w.wave} className="pm-tag pm-tag-muted">
                      {w.wave}: {w.scope}
                    </span>
                  ))}
                  {Object.entries(run.run).length > 0 &&
                    (() => {
                      const byRole = new Map<string, number>();
                      run.agents.forEach((a) =>
                        byRole.set(a.role, (byRole.get(a.role) ?? 0) + 1),
                      );
                      return [...byRole.entries()]
                        .slice(0, 6)
                        .map(([role, n]) => (
                          <span key={role} className="pm-tag pm-tag-info">
                            {role} ×{n}
                          </span>
                        ));
                    })()}
                </div>
                <ul className="pm-msgs">
                  {run.messages
                    .slice(-4)
                    .reverse()
                    .map((m) => {
                      const d = m.detail as {
                        from?: string;
                        to?: string;
                        kind?: string;
                        content?: string;
                      };
                      return (
                        <li key={m.id}>
                          <span className="pm-msg-route mono">
                            {d.from} → {d.to}
                          </span>
                          <span className="pm-sub">
                            {d.content || eventBrief(m)}
                          </span>
                        </li>
                      );
                    })}
                  {run.messages.length === 0 && (
                    <li className="pm-sub">
                      No agent-to-agent messages recorded for this run.
                    </li>
                  )}
                </ul>
              </>
            ) : (
              <p className="muted-note">No orchestration run recorded yet.</p>
            )}
          </ChartCard>

          <ChartCard
            className="pm-policycard"
            title="Policies"
            subtitle="Deterministic autonomy boundary — env-matched, re-validated before each change"
          >
            {policiesQ.data ? (
              <ul className="pm-policies">
                {policiesQ.data.items.map((p) => (
                  <li key={p.id} data-active={p.active ? "1" : undefined}>
                    <div className="pm-policy-top">
                      <b>{p.name}</b>
                      <StatePill
                        status={p.active ? "active" : "inactive"}
                        label={p.active ? "Active" : "Inactive"}
                      />
                    </div>
                    <div className="pm-policy-meta">
                      <span>{p.environment}</span>
                      <span>autonomy ≥ {p.min_risk_autonomous}</span>
                      <span>approval ≥ {p.require_approval_above_risk}</span>
                      <span>
                        reboot {p.reboot_allowed ? "allowed" : "blocked"}
                      </span>
                      <span>concurrency {p.max_concurrent}</span>
                      <span>retries {p.retry_limit}</span>
                      {p.enforce_window ? (
                        <span>
                          window {p.window_start}–{p.window_end} UTC
                        </span>
                      ) : (
                        <span>no window</span>
                      )}
                      {p.allow_mitigation ? (
                        <span>mitigation on</span>
                      ) : (
                        <span>mitigation off</span>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted-note">Loading policies…</p>
            )}
          </ChartCard>

          <ChartCard
            className="pm-txcard"
            title="Audit chain & execution transport"
            subtitle="Immutable hash-chained trail · SSH / WinRM policy-bounded patching"
          >
            <div className="pm-txgrid">
              <div>
                <span className="pm-k">Audit chain</span>
                {audits ? (
                  audits.valid ? (
                    <span className="pm-pill pm-pill-ok">
                      <i aria-hidden="true" /> Valid · {audits.events} events
                    </span>
                  ) : (
                    <span className="pm-pill pm-pill-bad">
                      <i aria-hidden="true" /> Chain broken
                    </span>
                  )
                ) : (
                  <span className="pm-sub">verifying…</span>
                )}
                {audits && (
                  <span className="pm-sub">
                    verified {ago(audits.verifiedAt)}
                  </span>
                )}
              </div>
              <div>
                <span className="pm-k">Transport</span>
                <span
                  className={`pm-pill ${realTx ? "pm-pill-ok" : "pm-pill-muted"}`}
                >
                  <i aria-hidden="true" />{" "}
                  {realTx ? "Real SSH/WinRM" : "Simulated sandbox"}
                </span>
                <span className="pm-sub">
                  {transportQ.data?.targets.length ?? 0} real target(s) · mode{" "}
                  {transportQ.data?.mode ?? "auto"}
                </span>
              </div>
            </div>
            <p className="pm-sub pm-txdesc">
              <Terminal size={12} aria-hidden="true" />{" "}
              {transportQ.data?.description ?? ov?.mode.transport}
            </p>
          </ChartCard>
        </div>
      </div>

      {drawerId && (
        <div
          className="pm-drawer-backdrop"
          onMouseDown={() => setDrawerId(null)}
        >
          <aside
            className="pm-drawer"
            role="dialog"
            aria-modal="true"
            aria-label={`Finding dossier ${drawerId}`}
            onMouseDown={(e) => e.stopPropagation()}
          >
            {detailQ.error && !detailQ.data ? (
              <div className="pm-drawer-body">
                <Notice
                  error={detailQ.error as Error}
                  retry={() => void detailQ.refetch()}
                />
              </div>
            ) : !detailQ.data ? (
              <div className="pm-drawer-body">
                <p className="muted-note">Loading dossier…</p>
              </div>
            ) : (
              (() => {
                const d = detailQ.data;
                return (
                  <>
                    <header className="pm-drawer-head">
                      <div className="pm-drawer-top">
                        <span className="pm-k">
                          Remediation dossier ·{" "}
                          <span className="mono">{d.id}</span>
                        </span>
                        <button
                          type="button"
                          className="pm-iconbtn"
                          onClick={() => setDrawerId(null)}
                          aria-label="Close dossier"
                        >
                          <X size={16} aria-hidden="true" />
                        </button>
                      </div>
                      <div className="pm-drawer-title">
                        <Prio p={d.priority} />
                        <div>
                          <div className="pm-drawer-cve mono">{d.cve}</div>
                          <div className="pm-drawer-name">{d.title}</div>
                          <div className="pm-sub">
                            <Cpu size={12} aria-hidden="true" />{" "}
                            {d.asset.hostname} · {d.asset.environment} ·{" "}
                            {d.asset.criticality} criticality · {d.asset.os} ·
                            owner {d.asset.owner || "unassigned"}
                          </div>
                        </div>
                        <StatePill status={d.status} />
                      </div>
                      <div className="pm-drawer-meta">
                        <span>
                          <Timer size={12} aria-hidden="true" /> detected{" "}
                          {when(d.detectedAt)}
                        </span>
                        <span>SLA due {when(d.slaDue)}</span>
                        <span
                          className={
                            d.slaStatus === "breached"
                              ? "pm-bad-text"
                              : d.slaStatus === "due_soon"
                                ? "pm-warn-text"
                                : ""
                          }
                        >
                          SLA {d.slaStatus}
                        </span>
                        {d.closedAt && <span>closed {when(d.closedAt)}</span>}
                      </div>
                      <div className="pm-drawer-actions">
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={
                            busy !== null ||
                            d.status === "awaiting_approval" ||
                            d.status === "remediating"
                          }
                          onClick={() => advance(d.id)}
                        >
                          <RotateCcw size={13} aria-hidden="true" />{" "}
                          {busy === `adv-${d.id}`
                            ? "Running…"
                            : d.status === "deferred"
                              ? "Re-evaluate & remediate"
                              : d.decision
                                ? "Re-run policy & remediate"
                                : "Advance finding"}
                        </button>
                        <button
                          type="button"
                          className="btn-ghost"
                          disabled={explainBusy || busy !== null}
                          onClick={() => explainFinding(d.id)}
                          title="Ask the LLM analyst agent to explain this finding (advisory only)"
                        >
                          <Sparkles size={13} aria-hidden="true" />{" "}
                          {explainBusy ? "Thinking…" : "Explain with AI"}
                        </button>
                        {d.approval?.status === "pending" && (
                          <>
                            <button
                              type="button"
                              className="btn-ghost"
                              disabled={busy !== null}
                              onClick={() =>
                                decide(d.approval!.id, false, d.id)
                              }
                            >
                              <X size={13} aria-hidden="true" /> Reject
                            </button>
                            <button
                              type="button"
                              className="btn-primary"
                              disabled={busy !== null}
                              onClick={() => decide(d.approval!.id, true, d.id)}
                            >
                              <CheckCircle2 size={13} aria-hidden="true" />{" "}
                              Approve &amp; dispatch
                            </button>
                          </>
                        )}
                      </div>
                    </header>

                    <div className="pm-drawer-body">
                      <section className="pm-dsec">
                        <h3>
                          <ShieldAlert size={14} aria-hidden="true" /> AI-driven
                          risk assessment
                        </h3>
                        <div className="pm-risk-model">
                          <div className="pm-score-box">
                            <b className={`pm-tone-${scoreTone(d.risk.score)}`}>
                              {Number(d.risk.score).toFixed(1)}
                            </b>
                            <span className="pm-sub">risk score / 100</span>
                            <Prio p={d.risk.priority} />
                            <span className="pm-sub">
                              age {d.risk.ageDays}d · SLA {d.risk.slaDays}d
                              window
                            </span>
                          </div>
                          <div>
                            <span className="pm-k">Why this rank</span>
                            <ul className="pm-reasons">
                              {d.risk.reasons.map((r, i) => (
                                <li key={i}>{r}</li>
                              ))}
                            </ul>
                          </div>
                        </div>
                        <div className="pm-breakdown">
                          {d.risk.breakdown.map((b) => (
                            <div key={b.label} className="pm-bdrow">
                              <span>{b.label}</span>
                              <span className="pm-bar">
                                <i
                                  className={`pm-bar-fill pm-fill-${scoreTone(d.risk.score)}`}
                                  style={{
                                    width: `${(b.value / Math.max(1, b.max)) * 100}%`,
                                  }}
                                />
                              </span>
                              <b className="mono">
                                {b.value}/{b.max}
                              </b>
                            </div>
                          ))}
                        </div>
                        <div className="pm-facts">
                          <div>
                            <span className="pm-k">CVSS</span>
                            <b>{d.vuln.cvss}</b>
                          </div>
                          <div>
                            <span className="pm-k">EPSS</span>
                            <b>
                              {(Number(d.vuln.epss || 0) * 100).toFixed(1)}%
                            </b>
                          </div>
                          <div>
                            <span className="pm-k">KEV</span>
                            <b className={d.vuln.kev ? "pm-bad-text" : ""}>
                              {d.vuln.kev ? "Yes" : "No"}
                            </b>
                          </div>
                          <div>
                            <span className="pm-k">Public exploit</span>
                            <b
                              className={
                                d.vuln.exploit_available ? "pm-warn-text" : ""
                              }
                            >
                              {d.vuln.exploit_available ? "Yes" : "No"}
                            </b>
                          </div>
                          <div>
                            <span className="pm-k">Exposure</span>
                            <b>{d.asset.exposure}</b>
                          </div>
                          <div>
                            <span className="pm-k">Threat actor</span>
                            <b>{d.vuln.threat_actor || "—"}</b>
                          </div>
                        </div>
                        {d.vuln.description && (
                          <p className="pm-sub pm-desc">{d.vuln.description}</p>
                        )}
                      </section>

                      <section className="pm-dsec">
                        <h3>
                          <Sparkles size={14} aria-hidden="true" /> AI agents —
                          prioritisation &amp; analyst narrative
                        </h3>
                        {(d.llmRationale || d.llmPriority) && (
                          <p className="pm-note">
                            <b>
                              LLM risk-scout ({d.llmPriority || d.priority}):
                            </b>{" "}
                            {d.llmRationale || "—"}
                          </p>
                        )}
                        {(() => {
                          const note = explain?.text || d.llmNote?.note || "";
                          const source =
                            explain?.source ||
                            d.llmNote?.source ||
                            d.llmNote?.model ||
                            "";
                          return note ? (
                            <>
                              <p className="pm-ai-note">{note}</p>
                              <span className="pm-sub">
                                Source: {source || "llm"} · advisory narrative
                                only — the deterministic policy engine remains
                                authoritative
                                {d.llmNote?.createdAt
                                  ? ` · saved ${when(d.llmNote.createdAt)}`
                                  : ""}
                              </span>
                            </>
                          ) : (
                            <p className="pm-sub">
                              No AI narrative for this finding yet — click
                              “Explain with AI”.
                            </p>
                          );
                        })()}
                      </section>

                      <section className="pm-dsec">
                        <h3>
                          <GitBranch size={14} aria-hidden="true" /> Patch
                          intelligence &amp; compatibility
                        </h3>
                        <div className="pm-target">
                          <div>
                            <span className="pm-k">Target fixed version</span>
                            <b className="mono pm-ok-text pm-target-ver">
                              {d.intel.targetVersion || "No vendor patch"}
                            </b>
                            <span className="pm-sub">
                              {d.intel.packageManager} · {d.intel.kind}
                              {d.intel.rebootRequired
                                ? " · reboot required"
                                : " · no reboot"}
                              {d.intel.restartService
                                ? ` · restart ${d.intel.restartService}`
                                : ""}
                            </span>
                          </div>
                          <div className="pm-tags">
                            <span
                              className={`pm-pill ${d.intel.available ? "pm-pill-ok" : "pm-pill-bad"}`}
                            >
                              <i aria-hidden="true" />{" "}
                              {d.intel.available
                                ? "Patch available"
                                : "Blocked"}
                            </span>
                            {d.intel.eol && (
                              <span className="pm-tag pm-tag-warn">
                                end-of-life platform
                              </span>
                            )}
                          </div>
                        </div>
                        <ul className="pm-checks">
                          {d.intel.checks.map((c) => (
                            <li
                              key={c.name}
                              className={`pm-check pm-check-${c.status}`}
                            >
                              {c.status === "ok" ? (
                                <CheckCircle2 size={13} aria-hidden="true" />
                              ) : c.status === "warn" ? (
                                <AlertTriangle size={13} aria-hidden="true" />
                              ) : (
                                <XCircle size={13} aria-hidden="true" />
                              )}
                              <code className="mono">{c.name}</code>
                              <span>{c.detail}</span>
                            </li>
                          ))}
                        </ul>
                        {d.intel.notes && (
                          <p className="pm-note">
                            <b>Rollout note:</b> {d.intel.notes}
                          </p>
                        )}
                        {d.intel.alternativeRemediation && (
                          <p className="pm-altbox">
                            <b>
                              <ShieldCheck size={13} aria-hidden="true" />{" "}
                              Alternative remediation / compensating controls
                            </b>
                            <span>{d.intel.alternativeRemediation}</span>
                          </p>
                        )}
                        {d.intel.commandsPreview.length > 0 && (
                          <>
                            <span className="pm-k pm-cmdlabel">
                              <Terminal size={12} aria-hidden="true" />{" "}
                              Execution plan (dry-run preview)
                            </span>
                            <pre className="pm-codeblock">
                              {d.intel.commandsPreview.join("\n")}
                            </pre>
                          </>
                        )}
                      </section>

                      <section className="pm-dsec">
                        <h3>
                          <KeyRound size={14} aria-hidden="true" /> Autonomous
                          decision &amp; policy
                        </h3>
                        <div className="pm-decision-line">
                          <span
                            className={`pm-pill pm-pill-${d.decision ? statusTone(d.decision) : "muted"}`}
                          >
                            <i aria-hidden="true" />{" "}
                            {d.decision
                              ? (STATUS_LABEL[d.decision] ?? d.decision)
                              : "Not yet decided"}
                          </span>
                          {d.autonomous && (
                            <span className="pm-tag pm-tag-ok">
                              <KeyRound size={11} aria-hidden="true" />{" "}
                              zero-HITL autonomous
                            </span>
                          )}
                          {d.policy.matched?.name && (
                            <span className="pm-tag pm-tag-muted">
                              {d.policy.matched.name}
                            </span>
                          )}
                        </div>
                        {d.policy.decisionReason && (
                          <p className="pm-decision-reason">
                            {d.policy.decisionReason}
                          </p>
                        )}
                        {d.policy.matched?.id && (
                          <div className="pm-bounds">
                            <span>
                              autonomy ≥ {d.policy.matched.min_risk_autonomous}
                            </span>
                            <span>
                              approval ≥{" "}
                              {d.policy.matched.require_approval_above_risk}
                            </span>
                            <span>window {d.policy.matched.window}</span>
                            <span>
                              reboot allowed{" "}
                              {String(!!d.policy.matched.reboot_allowed)}
                            </span>
                            <span>
                              concurrency {d.policy.matched.max_concurrent}
                            </span>
                            <span>
                              retry limit {d.policy.matched.retry_limit}
                            </span>
                          </div>
                        )}
                        {d.policy.hypothetical &&
                          d.status !== "awaiting_approval" && (
                            <p className="pm-note">
                              <b>Policy engine (live evaluation):</b>{" "}
                              {d.policy.hypothetical.decision.replace(
                                /_/g,
                                " ",
                              )}{" "}
                              — {d.policy.hypothetical.rationale}
                            </p>
                          )}
                        {d.approval && (
                          <div
                            className={`pm-approval-inline ${d.approval.status === "pending" ? "pm-approval-pending" : ""}`}
                          >
                            <div className="pm-approval-inline-head">
                              <UserCheck size={14} aria-hidden="true" />{" "}
                              Approval{" "}
                              <span className="mono">{d.approval.id}</span>{" "}
                              <StatePill status={d.approval.status} />
                            </div>
                            <span className="pm-sub">
                              Policy {d.approval.requested_by} · reason:{" "}
                              {d.approval.reason || "policy gate"} · requested{" "}
                              {when(d.approval.created_at)}
                              {d.approval.decided_by
                                ? ` · decided by ${d.approval.decided_by}`
                                : ""}
                            </span>
                            {d.approval.status === "pending" && (
                              <div className="pm-approval-actions">
                                <button
                                  type="button"
                                  className="btn-ghost"
                                  disabled={busy !== null}
                                  onClick={() =>
                                    decide(d.approval!.id, false, d.id)
                                  }
                                >
                                  <X size={13} aria-hidden="true" /> Reject
                                </button>
                                <button
                                  type="button"
                                  className="btn-primary"
                                  disabled={busy !== null}
                                  onClick={() =>
                                    decide(d.approval!.id, true, d.id)
                                  }
                                >
                                  <CheckCircle2 size={13} aria-hidden="true" />{" "}
                                  Approve &amp; dispatch
                                </button>
                              </div>
                            )}
                          </div>
                        )}
                      </section>

                      <section className="pm-dsec">
                        <h3>
                          <Play size={14} aria-hidden="true" /> Execution,
                          verification &amp; recovery
                        </h3>
                        {d.jobs.length === 0 ? (
                          <p className="pm-sub">
                            No execution job yet — the policy decision has not
                            authorised a change.
                          </p>
                        ) : (
                          d.jobs.map((j) => (
                            <article key={j.id} className="pm-job">
                              <div className="pm-job-head">
                                <span className="mono pm-strong">{j.id}</span>
                                <StatePill status={j.status} />
                                <span
                                  className={`pm-tag ${j.execution_mode === "real" ? "pm-tag-ok" : "pm-tag-muted"}`}
                                >
                                  {j.execution_mode === "real"
                                    ? "REAL transport"
                                    : "simulated"}
                                </span>
                                {j.canary ? (
                                  <span className="pm-tag pm-tag-info">
                                    canary
                                  </span>
                                ) : null}
                                <span className="pm-sub">
                                  attempt {j.attempt}
                                  {j.duration_ms != null
                                    ? ` · ${fmtMs(j.duration_ms)}`
                                    : ""}
                                </span>
                              </div>
                              {j.output?.detail && (
                                <p className="pm-sub">
                                  {j.output.detail}
                                  {j.output.reboot_required
                                    ? " · reboot required (not automatic)"
                                    : ""}
                                </p>
                              )}
                              {j.output?.commands &&
                                j.output.commands.length > 0 && (
                                  <pre className="pm-codeblock pm-codeblock-sm">
                                    {j.output.commands.join("\n")}
                                  </pre>
                                )}
                              {j.postcheck?.verification && (
                                <ul className="pm-checks pm-checks-tight">
                                  {j.postcheck.verification.map((c) => (
                                    <li
                                      key={c.name}
                                      className={`pm-check ${c.skipped ? "pm-check-skipped" : c.ok ? "pm-check-ok" : "pm-check-blocked"}`}
                                    >
                                      {c.skipped ? (
                                        <CircleAlert
                                          size={13}
                                          aria-hidden="true"
                                        />
                                      ) : c.ok ? (
                                        <CheckCircle2
                                          size={13}
                                          aria-hidden="true"
                                        />
                                      ) : (
                                        <XCircle size={13} aria-hidden="true" />
                                      )}
                                      <code className="mono">{c.name}</code>
                                      <span>{c.detail}</span>
                                    </li>
                                  ))}
                                </ul>
                              )}
                              {j.rollback && (
                                <p className="pm-altbox">
                                  <b>Rollback executed:</b>{" "}
                                  {j.rollback.detail || j.rollback.status}
                                  {j.rollback.restored_version
                                    ? ` · restored ${j.rollback.restored_version}`
                                    : ""}
                                </p>
                              )}
                              {j.error && (
                                <p className="pm-errorline">{j.error}</p>
                              )}
                            </article>
                          ))
                        )}
                      </section>

                      <section className="pm-dsec">
                        <h3>
                          <Cpu size={14} aria-hidden="true" /> Agents on this
                          finding · {d.agents.length}
                        </h3>
                        {d.agents.length === 0 ? (
                          <p className="pm-sub">
                            No agents have worked this finding yet.
                          </p>
                        ) : (
                          <ul className="pm-agentlist">
                            {d.agents.map((a) => (
                              <li key={a.id}>
                                <span className="mono pm-strong">{a.name}</span>
                                <span className="pm-tag pm-tag-muted">
                                  {a.role}
                                </span>
                                <StatePill status={a.status} />
                                <span className="pm-sub pm-agent-result">
                                  {resultSummary(a.role, a.result)}
                                </span>
                                <span className="pm-sub mono">
                                  {fmtMs(a.durationMs)}
                                </span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </section>

                      <section className="pm-dsec">
                        <h3>
                          <PlusCircle size={14} aria-hidden="true" /> Timeline ·{" "}
                          {d.events.length} events
                        </h3>
                        <ul className="pm-timeline">
                          {[...d.events]
                            .reverse()
                            .slice(0, 30)
                            .map((e) => (
                              <li key={e.id}>
                                <span className="pm-sub mono">
                                  {new Date(e.ts).toLocaleTimeString()}
                                </span>
                                <code
                                  className={`pm-act pm-act-${statusTone(actionTone(e.action))}`}
                                >
                                  {e.action}
                                </code>
                                <span className="pm-sub">{e.actor}</span>
                                <span className="pm-event-brief">
                                  {eventBrief(e)}
                                </span>
                              </li>
                            ))}
                        </ul>
                      </section>
                    </div>
                  </>
                );
              })()
            )}
          </aside>
        </div>
      )}
    </div>
  );
}

function actionTone(action: string): string {
  if (
    action.startsWith("finding.verified") ||
    action === "finding.closed" ||
    action === "job.succeeded" ||
    action === "run.finished"
  )
    return "verified";
  if (
    action.startsWith("job.failed") ||
    action.startsWith("finding.failed") ||
    action.startsWith("job.rollback") ||
    action.startsWith("finding.rolled_back") ||
    action.startsWith("incident.")
  )
    return "failed";
  if (action.startsWith("approval") || action === "finding.decision")
    return "deferred";
  if (action.startsWith("agent.spawned") || action.startsWith("agent.finished"))
    return "open";
  return "";
}

function resultSummary(role: string, result: unknown): string {
  if (!result || typeof result !== "object") return "";
  const r = result as Record<string, unknown>;
  const str = (v: unknown) => (typeof v === "string" ? v : "");
  if (role === "executor")
    return (
      str(r.detail) ||
      (r.recovered
        ? "retry succeeded"
        : r.status === "failed"
          ? "transient failure"
          : "upgrade applied")
    );
  if (role === "verifier")
    return (
      str(r.detail) || `${Array.isArray(r.checks) ? r.checks.length : 0} checks`
    );
  if (role === "recovery") return str(r.failure_class) || str(r.outcome);
  if (role === "provisioner") return `${str(r.transport)} lease`;
  if (role === "analyst")
    return `CVSS ${r.cvss ?? "?"} · EPSS ${Math.round(Number(r.epss ?? 0) * 100)}%${r.kev ? " · KEV" : ""}`;
  if (role === "mitigator")
    return `${Array.isArray(r.controls) ? r.controls.length : 0} compensating controls`;
  if (role === "risk-reassessment")
    return `residual risk ${r.residual_risk ?? "?"}`;
  return str(r.outcome) || str(r.detail) || "";
}
