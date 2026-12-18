import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Cpu,
  FileText,
  Network,
  Play,
  RefreshCw,
  Search,
  Server,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { PATCHPILOT_BASE, pp, ppPost } from "./patchpilot";
import { PatchPilotSettings } from "./patchpilot/PatchPilotSettings";
import { TargetGraph } from "./patchpilot/TargetGraph";
import { RunsPage } from "./patchpilot/Runs";
import { ActivityLog } from "./patchpilot/ActivityLog";
import {
  costBreakdown,
  fmtDur,
  fmtMoney,
  fmtNum,
  fmtWhen,
  normRunStatus,
  SevPill,
  shortText,
  StatusPill,
  usageCost,
} from "./patchpilot/shared";
import "./patchmanagement.css";
import "./patchpilot/patchpilot-pages.css";

/* ------------------------------------------------------------------ types */
type PPFinding = {
  id: string;
  assetId?: string;
  hostname: string;
  cve: string;
  title?: string;
  severity: string;
  cvss?: number | null;
  package?: string;
  packageManager?: string;
  installedVersion?: string | null;
  fixedVersion?: string | null;
  status: string;
  riskScore?: number;
  priority?: string;
  source?: string | null;
  description?: string;
  references?: string[];
  cveIds?: string[];
  location?: string | null;
  decisionReason?: string;
  statusNote?: string;
};

const OPEN_STATUSES = ["open", "remediating", "deferred"];
const SEV_ORDER = ["critical", "high", "medium", "low", "unknown"];
const FINDING_FILTERS: { id: string; label: string }[] = [
  { id: "all", label: "All" },
  { id: "open", label: "Open" },
  { id: "remediating", label: "Remediating" },
  { id: "verified", label: "Verified" },
  { id: "mitigated", label: "Mitigated" },
  { id: "rolled_back", label: "Rolled back" },
  { id: "failed", label: "Failed" },
];
const STATUS_LABEL: Record<string, string> = {
  open: "Open",
  remediating: "Remediating",
  verified: "Verified",
  mitigated: "Mitigated",
  rolled_back: "Rolled back",
  failed: "Failed",
  deferred: "Deferred",
};

function sevClass(s: string) {
  const sev = ["critical", "high", "medium", "low"].includes(s) ? s : "unknown";
  return `pm2-sev pm2-sev-${sev}`;
}
function stClass(s: string) {
  return `pm2-status pm2-st-${String(s || "unknown").toLowerCase().replace(/[^a-z_]/g, "")}`;
}

type View = "overview" | "runs" | "graph" | "activity" | "settings";

/* ============================================================== component */
export function PatchManagement() {
  const qc = useQueryClient();
  const [view, setView] = useState<View>("overview");
  const [targetId, setTargetId] = useState<string | null>(null);
  const [goal, setGoal] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; bad?: boolean } | null>(null);
  const toastTimer = useRef<number | null>(null);
  const [runSel, setRunSel] = useState<string | null>(null);
  const [drawerId, setDrawerId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [fStatus, setFStatus] = useState("all");
  const [fSeverity, setFSeverity] = useState("all");

  function notify(msg: string, bad = false) {
    setToast({ msg, bad });
    if (toastTimer.current) window.clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 5500);
  }

  const statusQ = useQuery({ queryKey: ["pm-status"], queryFn: () => pp<any>("/api/status"), refetchInterval: 5000 });
  const targetsQ = useQuery({ queryKey: ["pm-targets"], queryFn: () => pp<any>("/api/targets"), refetchInterval: 30000 });
  const findingsQ = useQuery({ queryKey: ["pm-findings"], queryFn: () => pp<any>("/api/findings?limit=1000"), refetchInterval: 6000 });
  const runsQ = useQuery({ queryKey: ["pm-runs"], queryFn: () => pp<any>("/api/runs?limit=50"), refetchInterval: 6000 });
  const usageQ = useQuery({ queryKey: ["pm-usage"], queryFn: () => pp<any>("/api/usage/summary?days=30"), refetchInterval: 30000 });
  const detailQ = useQuery({
    queryKey: ["pm-detail", drawerId],
    queryFn: () => pp<any>(`/api/findings/${encodeURIComponent(String(drawerId))}`),
    enabled: !!drawerId,
  });

  const status = statusQ.data;
  const usage = usageQ.data;
  const findings: PPFinding[] = useMemo(() => findingsQ.data?.items ?? [], [findingsQ.data]);
  const runs: any[] = useMemo(() => runsQ.data?.items ?? [], [runsQ.data]);
  const targets: any[] = useMemo(() => targetsQ.data?.targets ?? [], [targetsQ.data]);
  const activeRun: string | null = status?.activeRun ?? null;

  useEffect(() => {
    if (!targetId && targets.length) setTargetId(String(targets[0].id));
    else if (targetId && targets.length && !targets.some((t) => String(t.id) === targetId)) setTargetId(String(targets[0].id));
  }, [targets, targetId]);

  useEffect(() => {
    if (!drawerId) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setDrawerId(null);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [drawerId]);

  function refreshAll() {
    void qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith("pm-") });
  }

  const ciRepoCount = (targetsQ.data?.ciRepositories || []).length;
  const canRun = targets.length + ciRepoCount > 0;
  const llmOk = !!status?.llm?.configured;

  async function startRun() {
    if (!canRun) {
      notify("Add targets or CI repositories in Settings before starting a run.", true);
      setView("settings");
      return;
    }
    setBusy("run");
    try {
      const body: any = {};
      if (goal.trim()) body.goal = goal.trim();
      const res: any = await ppPost("/api/runs", body);
      setRunSel(res.runId);
      setGoal("");
      notify(`Autonomous run ${res.runId} started.`);
      refreshAll();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  }

  async function stopRun() {
    if (!activeRun) return;
    setBusy("stop");
    try {
      await ppPost(`/api/runs/${encodeURIComponent(activeRun)}/stop`, {});
      notify(`Stop requested for ${activeRun} — stopping at the next safe step.`);
      refreshAll();
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setBusy(null);
    }
  }

  /* ------------------------------------------------------------ derived data */
  const openFindings = useMemo(() => findings.filter((f) => OPEN_STATUSES.includes(f.status)), [findings]);
  const criticalOpen = openFindings.filter((f) => f.severity === "critical").length;
  const highOpen = openFindings.filter((f) => f.severity === "high").length;
  const verifiedCount = findings.filter((f) => f.status === "verified").length;
  const mitigatedCount = findings.filter((f) => f.status === "mitigated").length;

  const statusCounts = useMemo(() => {
    const m: Record<string, number> = { all: findings.length };
    for (const f of findings) m[f.status] = (m[f.status] || 0) + 1;
    return m;
  }, [findings]);

  const filteredFindings = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings
      .filter((f) => {
        if (fStatus !== "all" && f.status !== fStatus) return false;
        if (fSeverity !== "all" && f.severity !== fSeverity) return false;
        if (!q) return true;
        const hay = `${f.cve || ""} ${f.title || ""} ${f.package || ""} ${f.hostname || ""} ${f.id || ""} ${f.source || ""}`.toLowerCase();
        return hay.includes(q);
      })
      .sort((a, b) => {
        const so = SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity);
        if (so !== 0) return so;
        return (b.riskScore || 0) - (a.riskScore || 0);
      });
  }, [findings, fStatus, fSeverity, search]);

  const selTarget = useMemo(() => targets.find((t) => String(t.id) === targetId) || null, [targets, targetId]);
  const targetFindings = useMemo(
    () => (targetId ? findings.filter((f) => f.assetId === targetId || f.hostname === targetId) : findings),
    [findings, targetId],
  );
  const targetOpen = targetFindings.filter((f) => OPEN_STATUSES.includes(f.status)).length;
  const targetVerified = targetFindings.filter((f) => f.status === "verified").length;
  const targetCritical = targetFindings.filter((f) => OPEN_STATUSES.includes(f.status) && f.severity === "critical").length;

  const totals = status?.stats || {};
  const graphStats = status?.graph || { nodes: 0, edges: 0 };
  const usageTotal = usage?.total || {};
  const spend = usageCost(usageTotal);
  const spendBreakdown = costBreakdown(usageTotal);
  const detail = detailQ.data;
  const statusError = statusQ.error || findingsQ.error;

  return (
    <div className="patch-management">
      {/* ------------------------------------------------------------ header */}
      <div className="dash-head">
        <div>
          <h1>Patch Management</h1>
          <p className="muted-note">
            Autonomous agentic patch management
            {findings.length ? ` · ${findings.length} findings · ${openFindings.length} open` : ""}
          </p>
          <div className="pm-mode-row">
            <span className="pm-chip pm-chip-ok"><ShieldCheck size={12} aria-hidden="true" /> Zero-HITL · fully autonomous</span>
            <span className={`pm-chip ${targets.length ? "pm-chip-ok" : "pm-chip-muted"}`}>
              <Server size={12} aria-hidden="true" /> {targets.length ? `${targets.length} target(s)` : "No targets configured"}
            </span>
            <span className={`pm-chip ${llmOk ? "pm-chip-ok" : "pm-chip-warn"}`}>
              <Sparkles size={12} aria-hidden="true" /> {llmOk ? `LLM: ${status?.llm?.model || "configured"}` : "LLM not configured"}
            </span>
            {status?.autoRun?.enabled && (
              <span className="pm-chip pm-chip-ok" title="Targets are auto-analysed when saved; new vulnerability reports automatically start or queue a patch run.">
                <Sparkles size={12} aria-hidden="true" /> Auto-run: on
              </span>
            )}
            {(status?.queuedAutoRuns || []).map((q: any, i: number) => (
              <span key={i} className="pm-chip pm-chip-info" title={`Queued auto-run (${q.kind}): ${(q.reasons || []).join(", ")}`}>
                <Activity size={12} aria-hidden="true" /> Queued: {q.targetId} ({q.kind})
              </span>
            ))}
            {activeRun && (
              <span className="pm-chip pm-chip-info"><Activity size={12} aria-hidden="true" /> Run in progress · <span className="mono">{activeRun}</span></span>
            )}
          </div>
        </div>
        <div className="head-actions pm-actions">
          {activeRun && (
            <button type="button" className="btn-ghost" onClick={() => void stopRun()} disabled={busy !== null} title="Stop the active run at the next safe step">
              <X size={14} aria-hidden="true" /> Stop run
            </button>
          )}
          <button type="button" className="btn-ghost" onClick={refreshAll} disabled={busy !== null} title="Refresh live data">
            <RefreshCw size={14} aria-hidden="true" /> Refresh
          </button>
          <button
            type="button"
            className="btn-primary"
            onClick={() => void startRun()}
            disabled={busy !== null || !!activeRun || !canRun || !llmOk}
            title={!canRun ? "Add targets or CI repositories in Settings first" : !llmOk ? "Configure the LLM in Settings first" : "Start an autonomous patch-management run"}
          >
            <Play size={14} aria-hidden="true" /> {activeRun ? "Run in progress…" : "Start autonomous run"}
          </button>
        </div>
      </div>

      {/* --------------------------------------------------- target header (top) */}
      <div className="ppx-target-bar">
        <div className="ppx-target-picker">
          {targets.map((t) => (
            <button
              key={t.id}
              type="button"
              className={`ppx-target-pill${String(t.id) === targetId ? " active" : ""}`}
              onClick={() => setTargetId(String(t.id))}
            >
              <b>{t.id}</b>
              <span>{t.kind}{t.host ? ` · ${t.host}` : ""}</span>
            </button>
          ))}
          {!targets.length && <span className="ppx-muted">No targets configured yet — add one in Settings.</span>}
        </div>
        {selTarget && (
          <div className="ppx-target-detail">
            <div className="ppx-muted" style={{ fontSize: "0.8rem" }}>
              {selTarget.description || "Selected target"} · <span className="ppx-mono">{String(selTarget.id)}</span>
            </div>
            <div className="ppx-target-detail-metrics">
              <span><b>{targetOpen}</b> open findings</span>
              {targetCritical > 0 && <span className="ppx-bad"><b>{targetCritical}</b> critical open</span>}
              <span><b>{targetVerified}</b> verified resolved</span>
              <span><b>{targetFindings.length}</b> total findings</span>
            </div>
          </div>
        )}
      </div>

      {/* -------------------------------------------------------------- tabs */}
      <nav className="pm-view-tabs" aria-label="Patch Management views">
        <button type="button" className={`pm-view-tab${view === "overview" ? " active" : ""}`} aria-pressed={view === "overview"} onClick={() => setView("overview")}>
          <ShieldCheck size={14} aria-hidden="true" /> Overview
        </button>
        <button type="button" className={`pm-view-tab${view === "runs" ? " active" : ""}`} aria-pressed={view === "runs"} onClick={() => setView("runs")}>
          <FileText size={14} aria-hidden="true" /> Runs
        </button>
        <button type="button" className={`pm-view-tab${view === "graph" ? " active" : ""}`} aria-pressed={view === "graph"} onClick={() => setView("graph")}>
          <Network size={14} aria-hidden="true" /> Knowledge Graph
        </button>
        <button type="button" className={`pm-view-tab${view === "activity" ? " active" : ""}`} aria-pressed={view === "activity"} onClick={() => setView("activity")}>
          <Activity size={14} aria-hidden="true" /> Activity Log
        </button>
        <button type="button" className={`pm-view-tab${view === "settings" ? " active" : ""}`} aria-pressed={view === "settings"} onClick={() => setView("settings")}>
          <SettingsIcon size={14} aria-hidden="true" /> Settings
        </button>
      </nav>

      {toast && (
        <div role="status" className={`pm-toast ${toast.bad ? "pm-toast-bad" : ""}`}>
          {toast.bad ? <AlertTriangle size={14} aria-hidden="true" /> : <CheckCircle2 size={14} aria-hidden="true" />}
          <span>{toast.msg}</span>
          <button type="button" onClick={() => setToast(null)} aria-label="Dismiss notification"><X size={13} aria-hidden="true" /></button>
        </div>
      )}

      {view === "graph" && <TargetGraph targetId={targetId} onTargetChange={setTargetId} />}
      {view === "runs" && <RunsPage runId={runSel} setRunId={setRunSel} notify={notify} />}
      {view === "activity" && <ActivityLog />}
      {view === "settings" && <PatchPilotSettings notify={notify} />}

      {view === "overview" && (
        <div className="pp-page">
          {statusError && (
            <div className="pm2-panel" role="alert">
              <div className="pp-error">Could not reach the PatchPilot backend at {PATCHPILOT_BASE}: {String((statusError as Error)?.message || statusError)}</div>
              <div><button type="button" className="pp-btn pp-btn-sm" onClick={refreshAll}><RefreshCw size={12} /> Retry</button></div>
            </div>
          )}

          {/* KPIs */}
          <div className="pm2-kpis">
            <div className="pm2-kpi">
              <div className="pm2-kpi-top"><span>Open findings</span><ShieldAlert size={14} aria-hidden="true" /></div>
              <div className="pm2-kpi-val">{fmtNum(openFindings.length)}</div>
              <div className="pm2-kpi-sub">{criticalOpen} critical · {highOpen} high · {findings.length} total</div>
            </div>
            <div className="pm2-kpi">
              <div className="pm2-kpi-top"><span>Verified resolved</span><ShieldCheck size={14} aria-hidden="true" /></div>
              <div className="pm2-kpi-val">{fmtNum(verifiedCount)}</div>
              <div className="pm2-kpi-sub">{mitigatedCount} mitigated (exploit blocked) · {findings.length ? Math.round((verifiedCount / findings.length) * 100) : 0}% of findings</div>
            </div>
            <div className="pm2-kpi">
              <div className="pm2-kpi-top"><span>Autonomous runs</span><Activity size={14} aria-hidden="true" /></div>
              <div className="pm2-kpi-val">{fmtNum(totals.runs ?? runs.length)}</div>
              <div className="pm2-kpi-sub">{activeRun ? "run in progress" : runs[0] ? `last: ${normRunStatus(runs[0].status)}` : "no runs yet"}</div>
            </div>
            <div className="pm2-kpi pm2-kpi-cost">
              <div className="pm2-kpi-top"><span>LLM cost · USD vendor rates</span><Sparkles size={14} aria-hidden="true" /></div>
              <div className="pm2-kpi-val ppx-kpi-amount">{fmtMoney(spend.vendor, { precise: true }) || "—"}</div>
              <div className="pm2-kpi-sub">{fmtNum(usageTotal.totalTokens)} tokens · {fmtNum(usageTotal.calls)} calls</div>
              <div className="pm2-kpi-sub">
                {spendBreakdown.length ? spendBreakdown.join(" · ") : (spend.vendor == null ? "cost unavailable" : "")}
              </div>
            </div>
            <div className="pm2-kpi">
              <div className="pm2-kpi-top"><span>Knowledge graph</span><Network size={14} aria-hidden="true" /></div>
              <div className="pm2-kpi-val">{fmtNum(graphStats.nodes)}</div>
              <div className="pm2-kpi-sub">{fmtNum(graphStats.edges)} edges · {fmtNum(totals.agents)} agents · {fmtNum(totals.toolCalls)} tool calls</div>
            </div>
          </div>

          {/* setup banner */}
          {targets.length === 0 && runs.length === 0 && !activeRun && (
            <section className="pm2-banner">
              <h2><Sparkles size={16} aria-hidden="true" /> Set up autonomous patch management</h2>
              <p className="pm2-muted" style={{ margin: 0 }}>
                Add real targets, then start an autonomous run. Agents discover hosts, analyse services, build their own
                knowledge boards, apply real fixes, verify them independently and draft a human report.
              </p>
              <div className="pp-row">
                <button type="button" className="pp-btn" onClick={() => setView("settings")}><SettingsIcon size={14} aria-hidden="true" /> Open Settings</button>
              </div>
            </section>
          )}

          {/* run launcher (live only — no dry-run / human options) */}
          <section className="pm2-panel">
            <div className="pm2-panel-head">
              <h2><Play size={15} aria-hidden="true" /> Start autonomous run</h2>
              <span className="pm2-muted">Live execution · agents decide, change, verify and report</span>
            </div>
            <textarea
              className="pm2-goal"
              value={goal}
              onChange={(e) => setGoal(e.target.value)}
              placeholder="Optional goal — leave blank for the default live patch-management mission for all registered targets and CI repositories."
              aria-label="Run goal"
            />
            <div className="pp-row" style={{ justifyContent: "flex-end" }}>
              <div className="pp-row">
                {!llmOk && <span className="pp-error">LLM not configured — add it in Settings → LLM.</span>}
                {!canRun && <span className="pp-error">Add at least one target or CI repository in Settings first.</span>}
                <button type="button" className="pp-btn" onClick={() => void startRun()} disabled={busy !== null || !!activeRun || !canRun || !llmOk}>
                  <Play size={14} aria-hidden="true" /> {busy === "run" ? "Starting…" : activeRun ? "Run in progress…" : "Start autonomous run"}
                </button>
              </div>
            </div>
          </section>

          {/* recent runs */}
          <section className="pm2-panel">
            <div className="pm2-panel-head">
              <h2><FileText size={15} aria-hidden="true" /> Recent runs <span className="pm2-muted">({runs.length})</span></h2>
              <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => { setRunSel(null); setView("runs"); }}>
                All runs <ChevronRight size={12} />
              </button>
            </div>
            {!runs.length ? (
              <div className="pm2-empty">No runs yet. Start an autonomous run to see the agent team, actions and reports here.</div>
            ) : (
              <div className="ppx-run-list">
                {runs.slice(0, 5).map((r) => {
                  const st = normRunStatus(r.status);
                  const u = r.usage || {};
                  return (
                    <button
                      key={r.id}
                      type="button"
                      className="ppx-run-row"
                      onClick={() => {
                        setRunSel(r.id);
                        setView("runs");
                      }}
                    >
                      <div className="ppx-run-row-main">
                        <div className="ppx-row" style={{ gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}>
                          <span className="ppx-run-id">{r.id}</span>
                          <StatusPill status={st} />
                          {r.reportAvailable ? <span className="ppx-pill ppx-st-ok">report</span> : null}
                        </div>
                        <div className="ppx-run-row-goal">{shortText(r.goal || "", 170)}</div>
                        <div className="ppx-run-row-meta">
                          <span>{fmtWhen(r.started_at)}</span>
                          <span>{fmtDur(r.durationMs ?? r.summary?.duration_ms)}</span>
                          <span>{r.agents ?? r.summary?.agents ?? 0} agents</span>
                          <span className="ppx-cost-inline">
                            <b>{fmtMoney(usageCost(u).vendor, { precise: true }) || "—"}</b> USD · {fmtNum(u.totalTokens)} tokens
                          </span>
                        </div>
                      </div>
                      <div className="ppx-run-row-outcomes">
                        <span><b>{r.open ?? 0}</b> open</span>
                        <span className="ppx-ok"><b>{r.verified ?? 0}</b> verified</span>
                        <span><b>{r.mitigated ?? 0}</b> mitigated</span>
                        <ChevronRight size={16} />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </section>

          {/* findings */}
          <section className="pm2-panel">
            <div className="pm2-panel-head">
              <h2>
                <ShieldAlert size={15} aria-hidden="true" /> Findings <span className="pm2-muted">({filteredFindings.length} shown{targetId ? ` · target ${targetId}` : ""})</span>
              </h2>
              <div className="pp-row">
                <span className="pm2-search">
                  <Search size={14} aria-hidden="true" />
                  <input className="pp-input" placeholder="Search CVE, package, host, title…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search findings" />
                </span>
                <select className="pp-select" style={{ width: "auto" }} value={fSeverity} onChange={(e) => setFSeverity(e.target.value)} aria-label="Severity filter">
                  <option value="all">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="unknown">Unknown</option>
                </select>
              </div>
            </div>
            <div className="pm2-filters">
              {FINDING_FILTERS.map((f) => (
                <button key={f.id} type="button" className={`pm2-chipbtn${fStatus === f.id ? " active" : ""}`} aria-pressed={fStatus === f.id} onClick={() => setFStatus(f.id)}>
                  {f.label} <span className="n">{statusCounts[f.id] ?? 0}</span>
                </button>
              ))}
            </div>
            {!findings.length ? (
              <div className="pm2-empty">No findings yet. Start an autonomous run, pull from a vulnerability platform, or import a scanner report in Settings.</div>
            ) : !filteredFindings.length ? (
              <div className="pm2-empty">No findings match these filters.</div>
            ) : (
              <div className="pp-table-wrap pm2-scroll" style={{ maxHeight: 460 }}>
                <table className="pm2-table">
                  <thead>
                    <tr><th>Severity</th><th>CVE / Title</th><th>Component</th><th>Target</th><th>Source</th><th>Status</th><th></th></tr>
                  </thead>
                  <tbody>
                    {filteredFindings.map((f) => (
                      <tr key={f.id}>
                        <td><span className={sevClass(f.severity)}>{f.severity}</span></td>
                        <td>
                          <b className="pm2-mono">{f.cve}</b>
                          <div className="pm2-muted">{shortText(f.title || "", 100)}</div>
                        </td>
                        <td>
                          <span className="pm2-mono">{f.package || "—"}</span>
                          {(f.installedVersion || f.fixedVersion) && (
                            <div className="pm2-muted">{f.installedVersion || "—"}{f.fixedVersion ? ` → ${f.fixedVersion}` : " · no fix reported"}</div>
                          )}
                        </td>
                        <td className="pm2-mono">{f.hostname}</td>
                        <td className="pm2-muted">{f.source || "—"}</td>
                        <td><span className={stClass(f.status)}>{STATUS_LABEL[f.status] || f.status}</span></td>
                        <td>
                          <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => setDrawerId(f.id)}>
                            Inspect <ChevronRight size={12} aria-hidden="true" />
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      )}

      {/* finding dossier drawer */}
      {drawerId && (
        <div className="ppx-drawer-backdrop" onClick={() => setDrawerId(null)} role="presentation">
          <aside className="ppx-drawer" onClick={(e) => e.stopPropagation()} aria-label="Finding details">
            <div className="ppx-drawer-head">
              <div>
                <span className="ppx-kicker">Finding dossier</span>
                <h3>{detail ? shortText(detail.title || detail.cve, 110) : "Loading…"}</h3>
                {detail && (
                  <div className="ppx-row" style={{ gap: "0.4rem", marginTop: 6, flexWrap: "wrap" }}>
                    <SevPill severity={detail.severity} />
                    <StatusPill status={detail.status} />
                    <span className="ppx-muted">{detail.hostname} · {detail.source}</span>
                  </div>
                )}
              </div>
              <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => setDrawerId(null)} aria-label="Close"><X size={14} /></button>
            </div>
            {detailQ.error && <div className="ppx-error">{String((detailQ.error as Error)?.message || detailQ.error)}</div>}
            {!detail && detailQ.isLoading && <div className="ppx-muted">Loading finding…</div>}
            {detail && (
              <>
                {detail.description && (
                  <div className="ppx-drawer-section">
                    <div className="ppx-drawer-label">Description</div>
                    <p className="ppx-detail-desc">{detail.description}</p>
                  </div>
                )}
                {(detail.statusNote || detail.decisionReason) && (
                  <div className="ppx-drawer-section">
                    <div className="ppx-drawer-label">Current status note</div>
                    <p className="ppx-detail-desc">{detail.statusNote || detail.decisionReason}</p>
                  </div>
                )}
                {detail.location && (
                  <div className="ppx-muted ppx-small">Location: <span className="ppx-mono">{detail.location}</span></div>
                )}
                <div className="ppx-drawer-section">
                  <div className="ppx-drawer-label">Status &amp; verification history</div>
                  {!(detail.statusHistory || []).length && <div className="ppx-muted">No recorded status transitions yet.</div>}
                  {(detail.statusHistory || []).map((h: any) => (
                    <div key={h.id} className="ppx-history-item">
                      <div className="ppx-row" style={{ gap: "0.4rem", alignItems: "center", flexWrap: "wrap" }}>
                        <StatusPill status={h.from_status} /> <span className="ppx-muted">→</span> <StatusPill status={h.to_status} />
                        <span className="ppx-muted ppx-small">{fmtWhen(h.created_at)} · {h.agent_role || h.agent_id || "system"}</span>
                        {h.verification ? <span className="ppx-pill ppx-st-ok">verification evidence</span> : <span className="ppx-pill ppx-st-muted">no verification</span>}
                      </div>
                      {h.note && <p className="ppx-detail-desc">{h.note}</p>}
                      {h.verification && (
                        <details className="ppx-raw">
                          <summary>Verification details</summary>
                          <pre className="ppx-json">{JSON.stringify(h.verification, null, 2)}</pre>
                        </details>
                      )}
                    </div>
                  ))}
                </div>
                {detail.references?.length > 0 && (
                  <div className="ppx-drawer-section">
                    <div className="ppx-drawer-label">References</div>
                    {detail.references.map((r: string) => (
                      <div key={r} className="ppx-small"><a href={r} target="_blank" rel="noreferrer" className="ppx-link">{r}</a></div>
                    ))}
                  </div>
                )}
              </>
            )}
          </aside>
        </div>
      )}
      {view === "overview" && (
        <div className="ppx-muted ppx-small" style={{ marginTop: 4 }}>
          <Cpu size={11} style={{ verticalAlign: -1 }} /> {fmtNum(totals.toolCalls)} tool calls across {fmtNum(totals.agents)} agents · run details, action logs and reports live in the Runs and Activity Log tabs.
        </div>
      )}
    </div>
  );
}
