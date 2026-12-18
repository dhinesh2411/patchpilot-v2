import { useEffect, useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  Bot,
  ChevronRight,
  Download,
  FileText,
  RefreshCw,
  Sparkles,
  Terminal,
  X,
} from "lucide-react";
import { PATCHPILOT_BASE, pp, ppPost } from "../patchpilot";
import {
  costBreakdown,
  fmtDur,
  fmtMoney,
  fmtNum,
  fmtWhen,
  JsonBlock,
  MarkdownBody,
  normRunStatus,
  shortText,
  StatusPill,
  usageCost,
} from "./shared";
import "./patchpilot-pages.css";

/* ------------------------------------------------------------------ helpers */
function costText(usage: any) {
  const c = usageCost(usage);
  const v = fmtMoney(c.vendor, { precise: true });
  const parts = costBreakdown(usage);
  if (v) return parts.length ? `${v} (${parts.join(" · ")})` : v;
  return parts.join(" · ") || "—";
}

function toolCategory(tool: string): { label: string; color: string } {
  const t = tool || "";
  if (t === "ssh_exec" || t === "ssh_write_file" || t === "winrm_exec") return { label: "shell", color: "#60a5fa" };
  if (t.startsWith("docker_")) return { label: "docker", color: "#fbbf24" };
  if (t.startsWith("k8s_")) return { label: "k8s", color: "#a78bfa" };
  if (t.startsWith("linux_") || t.startsWith("windows_")) return { label: "patch", color: "#34d399" };
  if (t === "http_probe" || t === "tcp_probe" || t === "probe_service") return { label: "probe", color: "#22d3ee" };
  if (t.startsWith("trivy_") || t.startsWith("grype_") || t.startsWith("osv_") || t.startsWith("nuclei_") || t.startsWith("scanner_")) return { label: "scan", color: "#f472b6" };
  if (t === "spawn_agent" || t === "spawn_agents") return { label: "team", color: "#2ce5b5" };
  if (t.includes("finding") || t === "record_vulnerability") return { label: "finding", color: "#f87171" };
  if (t.includes("graph_view") || t.includes("service") || t === "record_service_analysis" || t.includes("kg_")) return { label: "knowledge", color: "#38bdf8" };
  if (t.startsWith("ci_")) return { label: "ci/cd", color: "#34d399" };
  if (t === "discover_target" || t === "read_inventory" || t === "list_targets") return { label: "discover", color: "#94a3b8" };
  return { label: "tool", color: "#94a3b8" };
}

function argSummary(tool: string, args: any): string {
  if (!args || typeof args !== "object") return "";
  switch (tool) {
    case "ssh_exec":
      return shortText(args.command || "", 150);
    case "ssh_write_file":
      return `write ${args.file_path || args.path || "file"}`;
    case "spawn_agents":
      return Array.isArray(args.agents)
        ? `${args.agents.length} agents: ${args.agents.map((a: any) => a?.role || "").filter(Boolean).slice(0, 4).join(", ")}${args.agents.length > 4 ? "…" : ""}`
        : shortText(args.agents, 120);
    case "spawn_agent":
      return `role ${args.role || ""}: ${shortText(args.task || "", 100)}`;
    case "update_finding_status":
      return `status → ${args.status || ""} · ${(args.finding_ids || [args.finding_id]).filter(Boolean).length} finding(s)${args.note ? ` · ${shortText(args.note, 80)}` : ""}`;
    case "record_vulnerability":
      return `${args.severity || ""} · ${args.title || ""}`.trim();
    case "define_graph_view":
      return `board "${args.title || args.name || args.view_id || ""}" · mode ${args.mode || "replace"}`;
    case "record_service_analysis":
      return `service ${args.service_name || ""}`;
    case "docker_run":
    case "docker_update_container_image":
      return shortText({ container: args.container || args.name, image: args.image, ports: args.ports || args.port }, 130);
    case "linux_apply_upgrade":
      return `packages: ${shortText(args.packages || args.package || "", 110)}`;
    default: {
      const s = shortText(args, 150);
      return s === "{}" ? "" : s;
    }
  }
}

/* ------------------------------------------------------------------ tool detail drawer */
export function ToolCallDrawer({ callId, onClose }: { callId: number; onClose: () => void }) {
  const q = useQuery({
    queryKey: ["pm-toolcall", callId],
    queryFn: () => pp<any>(`/api/tool-calls/${callId}`),
  });
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  const d = q.data;
  const cat = d ? toolCategory(d.tool) : null;
  return (
    <div className="ppx-drawer-backdrop" onClick={onClose} role="presentation">
      <aside className="ppx-drawer" onClick={(e) => e.stopPropagation()} aria-label="Tool call details">
        <div className="ppx-drawer-head">
          <div>
            <span className="ppx-kicker">Exact action &amp; output</span>
            <h3>{d ? `${d.tool}` : "Loading…"}</h3>
            {d && (
              <div className="ppx-muted">
                {d.agentRole || d.agentId} · {fmtWhen(d.createdAt)} · {fmtDur(d.durationMs)} ·{" "}
                <span style={{ color: d.ok ? "#34d399" : "#f87171" }}>{d.ok ? "succeeded" : "failed"}</span>
                {d.blocked ? " · blocked (dry-run)" : ""}
              </div>
            )}
          </div>
          <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={onClose} aria-label="Close">
            <X size={14} />
          </button>
        </div>
        {q.error && <div className="ppx-error">{String((q.error as Error)?.message || q.error)}</div>}
        {d && (
          <>
            <div className="ppx-drawer-section">
              <div className="ppx-drawer-label" style={{ color: cat?.color }}>
                Exact input (arguments)
              </div>
              <JsonBlock value={d.arguments} maxHeight={260} />
            </div>
            <div className="ppx-drawer-section">
              <div className="ppx-drawer-label">Exact output</div>
              {d.outputText ? <pre className="ppx-json">{d.outputText}</pre> : null}
              {d.error && <div className="ppx-error">{String(d.error)}</div>}
              <JsonBlock value={d.result} maxHeight={420} />
            </div>
            {d.snapshots?.length > 0 && (
              <div className="ppx-drawer-section">
                <div className="ppx-drawer-label">Stored evidence snapshots ({d.snapshots.length})</div>
                {d.snapshots.map((s: any) => (
                  <details key={s.id} className="ppx-raw" open={d.snapshots.length === 1}>
                    <summary>{s.id} · {s.kind}</summary>
                    <pre className="ppx-json">{s.raw}</pre>
                  </details>
                ))}
              </div>
            )}
            {d.events?.length > 0 && (
              <div className="ppx-drawer-section">
                <div className="ppx-drawer-label">Related events ({d.events.length})</div>
                <JsonBlock value={d.events} maxHeight={220} />
              </div>
            )}
          </>
        )}
      </aside>
    </div>
  );
}

/* ------------------------------------------------------------------ run detail */
function RunDetail({ runId, onBack, notify }: { runId: string; onBack: () => void; notify: (m: string, bad?: boolean) => void }) {
  const qc = useQueryClient();
  const [agentId, setAgentId] = useState<string | null>(null);
  const [toolCallId, setToolCallId] = useState<number | null>(null);
  const [drafting, setDrafting] = useState(false);

  const traceQ = useQuery({
    queryKey: ["pm-trace", runId],
    queryFn: () => pp<any>(`/api/runs/${encodeURIComponent(runId)}/trace`),
    refetchInterval: (query: any) => {
      const st = (query?.state?.data as any)?.run?.status;
      return st === "running" || st === "queued" ? 2500 : 8000;
    },
  });
  const reportQ = useQuery({
    queryKey: ["pm-report", runId],
    queryFn: () => pp<any>(`/api/runs/${encodeURIComponent(runId)}/report?format=json`),
    enabled: !!runId,
    retry: false,
  });

  const trace = traceQ.data;
  const run = trace?.run;
  const agents: any[] = trace?.agents || [];
  const usage = trace?.totals || {};
  const planTasks: any[] = trace?.plan?.tasks || [];
  const planDone = planTasks.filter((t) => t.status === "done").length;
  useEffect(() => {
    if (!agentId && agents.length) {
      const root = agents.find((a) => !a.parent_id) || agents[0];
      setAgentId(root.id);
    } else if (agentId && agents.length && !agents.some((a) => a.id === agentId)) {
      setAgentId((agents.find((a) => !a.parent_id) || agents[0]).id);
    }
  }, [agents, agentId]);

  const selectedAgent = useMemo(() => agents.find((a) => a.id === agentId) || null, [agents, agentId]);
  const childrenByParent = useMemo(() => {
    const m: Record<string, any[]> = {};
    for (const a of agents) {
      const p = a.parent_id || "__root__";
      (m[p] = m[p] || []).push(a);
    }
    return m;
  }, [agents]);

  const report = reportQ.data;
  const reportAvailable = !!report?.available && !!report?.report;

  async function draftReport() {
    setDrafting(true);
    try {
      const res = await ppPost<any>(`/api/runs/${encodeURIComponent(runId)}/report/draft`, {});
      if (res.ok) notify("Agent report drafted.");
      else notify(`Report drafting used the factual fallback: ${res.error || "LLM call failed"}`, true);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["pm-report", runId] }),
        qc.invalidateQueries({ queryKey: ["pm-trace", runId] }),
        qc.invalidateQueries({ queryKey: ["pm-runs"] }),
      ]);
    } catch (e: any) {
      notify(String(e?.message || e), true);
    } finally {
      setDrafting(false);
    }
  }

  function renderAgentTree(parentId: string, depth: number) {
    const list = childrenByParent[parentId] || [];
    return list.map((a) => (
      <div key={a.id} style={{ marginLeft: depth ? 16 : 0 }}>
        <button
          type="button"
          className={`ppx-agent-card${agentId === a.id ? " active" : ""}`}
          onClick={() => setAgentId(a.id)}
        >
          <div className="ppx-agent-top">
            <span className="ppx-agent-role">
              {depth === 0 ? <Sparkles size={13} /> : <Bot size={13} />} {a.role}
            </span>
            <StatusPill status={a.status} />
          </div>
          <div className="ppx-agent-meta">
            <span className="ppx-agent-cost">{fmtMoney(usageCost(a.usage).vendor, { precise: true }) || "—"}</span>
            <span>{fmtNum(a.usage?.totalTokens)} tok</span>
            <span>{a.steps?.length ?? 0} steps</span>
            <span>{a.toolCallCount} tools</span>
            <span>{fmtDur(a.durationMs)}</span>
          </div>
          {a.parent_id && (
            <div className="ppx-agent-parent">
              spawned by {agents.find((x) => x.id === a.parent_id)?.role || "parent"}
            </div>
          )}
        </button>
        {renderAgentTree(a.id, depth + 1)}
      </div>
    ));
  }

  const st = normRunStatus(run?.status);
  const htmlUrl = `${PATCHPILOT_BASE}/api/runs/${encodeURIComponent(runId)}/report?format=html`;
  const pdfUrl = `${PATCHPILOT_BASE}/api/runs/${encodeURIComponent(runId)}/report?format=pdf`;

  return (
    <div className="ppx-run-detail">
      <div className="ppx-row-between">
        <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={onBack}>
          <ArrowLeft size={13} /> All runs
        </button>
        <button
          type="button"
          className="pp-btn pp-btn-ghost pp-btn-sm"
          onClick={() => {
            void qc.invalidateQueries({ queryKey: ["pm-trace", runId] });
            void qc.invalidateQueries({ queryKey: ["pm-report", runId] });
          }}
        >
          <RefreshCw size={12} /> Refresh
        </button>
      </div>

      {traceQ.error && <div className="ppx-panel ppx-error">{String((traceQ.error as Error)?.message || traceQ.error)}</div>}

      {run && (
        <div className="ppx-panel ppx-run-head">
          <div className="ppx-run-head-main">
            <div className="ppx-row" style={{ gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
              <span className="ppx-run-id">{run.id}</span>
              <StatusPill status={st} />
              <span className="ppx-muted">
                {fmtWhen(run.startedAt || run.createdAt)} → {run.finishedAt ? fmtWhen(run.finishedAt) : "in progress"} · {fmtDur(run.durationMs)}
              </span>
            </div>
            <p className="ppx-run-goal">{run.goal}</p>
            <div className="ppx-run-stats">
              <span><b>{agents.length}</b> agents</span>
              <span><b>{usage.toolCalls ?? 0}</b> tool calls{usage.toolCallsFailed ? ` (${usage.toolCallsFailed} failed)` : ""}</span>
            </div>
            {run.error && <div className="ppx-error">{run.error}</div>}
          </div>
          <div className="ppx-run-cost" title="USD value of the real tokens at the vendor's list rates (from provider API / provider-reported list_price)">
            <span className="ppx-kicker">USD · vendor list rates</span>
            <b className="ppx-run-cost-amount">{fmtMoney(usageCost(usage).vendor, { precise: true }) || "—"}</b>
            <span className="ppx-run-cost-sub">{fmtNum(usage.totalTokens)} tokens · {usage.calls ?? 0} LLM calls</span>
            {costBreakdown(usage).length > 0 && <span className="ppx-run-cost-sub">{costBreakdown(usage).join(" · ")}</span>}
          </div>
          <div className="ppx-run-head-actions">
            {st === "completed" && reportAvailable && (
              <>
                <a className="pp-btn pp-btn-ghost pp-btn-sm" href={htmlUrl} target="_blank" rel="noreferrer">
                  <Download size={12} /> Export HTML
                </a>
                <a className="pp-btn pp-btn-ghost pp-btn-sm" href={pdfUrl} target="_blank" rel="noreferrer">
                  <Download size={12} /> Export PDF
                </a>
              </>
            )}
            {st === "completed" && !reportAvailable && (
              <button type="button" className="pp-btn pp-btn-sm" disabled={drafting} onClick={() => void draftReport()}>
                <FileText size={12} /> {drafting ? "Drafting report…" : "Draft agent report"}
              </button>
            )}
          </div>
        </div>
      )}

      {run && (
        <div className="ppx-panel ppx-report-panel">
          <div className="ppx-section-head">
            <h3><FileText size={15} /> Report</h3>
            <span className="ppx-muted">Agent-written for humans · no raw tool logs</span>
          </div>
          {st !== "completed" ? (
            <div className="ppx-muted">
              {st === "failed"
                ? "This run did not complete, so no full report was drafted. Inspect the team activity below for what happened."
                : "The report is drafted by the agent after the run completes."}
            </div>
          ) : reportQ.isLoading ? (
            <div className="ppx-muted">Loading report…</div>
          ) : reportAvailable ? (
            <div className="ppx-report">
              <div className="ppx-report-title">{report.report.title}</div>
              <div className="ppx-report-meta">
                Drafted by the {report.report.source === "agent_report_writer" ? "report-writer agent" : "factual fallback"}
                {report.report.model ? ` (${report.report.model})` : ""} · {fmtWhen(report.report.generated_at)}
                {report.report.error ? ` · note: ${report.report.error}` : ""}
              </div>
              {(report.report.sections || []).map((s: any, i: number) => (
                <section key={i} className="ppx-report-section">
                  <h4>{s.heading}</h4>
                  <MarkdownBody text={s.body || ""} />
                </section>
              ))}
            </div>
          ) : (
            <div className="ppx-muted">
              No agent-drafted report stored yet.{" "}
              <button type="button" className="pp-btn pp-btn-sm" disabled={drafting} onClick={() => void draftReport()}>
                {drafting ? "Drafting…" : "Draft agent report"}
              </button>
            </div>
          )}
        </div>
      )}

      {trace && (
        <div className="ppx-panel ppx-plan-panel">
          <div className="ppx-section-head">
            <h3><FileText size={15} /> Agent plan</h3>
            <span className="ppx-muted">
              {planTasks.length ? `${planDone}/${planTasks.length} done · updated ${fmtWhen(trace.plan?.updatedAt)}` : "No plan recorded"}
            </span>
          </div>
          {planTasks.length > 0 ? (
            <div className="ppx-plan-list">
              {planTasks.map((t: any, i: number) => (
                <div key={t.id || i} className="ppx-plan-item">
                  <StatusPill status={t.status} label={String(t.status || "todo").replace(/_/g, " ")} />
                  <span className="ppx-plan-title">{t.title}</span>
                  {t.owner && <span className="ppx-chip">{t.owner}</span>}
                  {t.notes && <span className="ppx-muted ppx-small">{shortText(t.notes, 120)}</span>}
                </div>
              ))}
            </div>
          ) : (
            <div className="ppx-muted">The agents have not written a shared plan for this run.</div>
          )}
        </div>
      )}

      {trace && (
        <div className="ppx-run-body">
          <div className="ppx-panel ppx-team-panel">
            <div className="ppx-section-head">
              <h3><Bot size={15} /> Agent team</h3>
              <span className="ppx-muted">Click an agent to see its line-by-line actions</span>
            </div>
            <div className="ppx-team">
              {renderAgentTree("__root__", 0)}
              {!agents.length && <div className="ppx-muted">No agents recorded.</div>}
            </div>
            {usage.unattributedUsage && usage.unattributedUsage.calls > 0 && (
              <div className="ppx-muted ppx-small">
                Run-level usage (report drafting): {fmtNum(usage.unattributedUsage.totalTokens)} tokens · {fmtMoney(usage.unattributedUsage.costUsd, { precise: true }) || "—"}
              </div>
            )}
          </div>

          <div className="ppx-panel ppx-timeline-panel">
            <div className="ppx-section-head">
              <h3>
                <Terminal size={15} /> {selectedAgent ? `${selectedAgent.role} — actions` : "Actions"}
              </h3>
              {selectedAgent && (
                <span className="ppx-muted">
                  <b className="ppx-step-cost">{fmtMoney(usageCost(selectedAgent.usage).vendor, { precise: true }) || "—"}</b> USD value ·{" "}
                  {fmtNum(selectedAgent.usage?.totalTokens)} tokens · {selectedAgent.steps?.length ?? 0} steps
                </span>
              )}
            </div>
            {selectedAgent?.status === "spawned" || selectedAgent?.status === "running" ? (
              <div className="ppx-live-note">Agent is working… actions appear as they complete.</div>
            ) : null}
            {selectedAgent && (
              <div className="ppx-timeline">
                {(selectedAgent.steps || []).map((step: any) => (
                  <div className="ppx-step" key={step.index}>
                    <div className="ppx-step-rail">
                      <span className="ppx-step-dot" />
                    </div>
                    <div className="ppx-step-body">
                      <div className="ppx-step-head">
                        <span className="ppx-step-no">Step {step.index}</span>
                        <span className="ppx-muted">{fmtWhen(step.at)}</span>
                        {step.usage && (
                          <span className="ppx-muted">
                            <b className="ppx-step-cost">{fmtMoney(usageCost(step.usage).vendor, { precise: true }) || "—"}</b> · {fmtNum(step.usage.totalTokens)} tok
                          </span>
                        )}
                      </div>
                      {step.text && (
                        <div className="ppx-step-text">
                          <MarkdownBody text={step.text} />
                        </div>
                      )}
                      {(step.toolCalls || []).length > 0 && (
                        <div className="ppx-tools">
                          {step.toolCalls.map((tc: any, idx: number) => {
                            const cat = toolCategory(tc.tool);
                            const clickable = tc.detailAvailable && typeof tc.callId === "number";
                            const ok = tc.ok === true;
                            const failed = tc.ok === false;
                            return (
                              <button
                                key={`${tc.callId || idx}-${idx}`}
                                type="button"
                                className={`ppx-tool-row${clickable ? " clickable" : ""}`}
                                onClick={() => clickable && setToolCallId(Number(tc.callId))}
                                title={clickable ? "Open exact input and output" : ""}
                              >
                                <span className="ppx-tool-cat" style={{ background: `${cat.color}22`, color: cat.color, borderColor: `${cat.color}55` }}>
                                  {cat.label}
                                </span>
                                <span className="ppx-tool-name">{tc.tool}</span>
                                <span className="ppx-tool-arg">{argSummary(tc.tool, tc.arguments) || tc.resultPreview || ""}</span>
                                <span className="ppx-tool-result">
                                  {failed ? (
                                    <span className="ppx-tool-fail">✗ {shortText(tc.error || tc.resultPreview || "failed", 70)}</span>
                                  ) : tc.blocked ? (
                                    <span className="ppx-tool-blocked">blocked (dry-run)</span>
                                  ) : ok ? (
                                    <span className="ppx-tool-ok">✓ {shortText(tc.resultPreview || "ok", 70)}</span>
                                  ) : null}
                                </span>
                                <span className="ppx-tool-dur">{fmtDur(tc.durationMs)}</span>
                                {clickable && <ChevronRight size={13} className="ppx-tool-chev" />}
                              </button>
                            );
                          })}
                        </div>
                      )}
                      {!(step.toolCalls || []).length && !step.text && <div className="ppx-muted">(empty step)</div>}
                    </div>
                  </div>
                ))}
                {!selectedAgent.steps?.length && <div className="ppx-muted">No steps recorded for this agent.</div>}
                {selectedAgent.finalText && (
                  <div className="ppx-final-block">
                    <div className="ppx-drawer-label">Agent&apos;s final report to its parent</div>
                    <MarkdownBody text={selectedAgent.finalText} />
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {toolCallId != null && <ToolCallDrawer callId={toolCallId} onClose={() => setToolCallId(null)} />}
      {traceQ.isLoading && !trace && <div className="ppx-panel ppx-muted">Loading run…</div>}
      {!traceQ.isLoading && !trace && !traceQ.error && <div className="ppx-panel ppx-muted">Run not found.</div>}
      {run && (st === "running" || st === "queued") && (
        <div className="ppx-muted ppx-small">Live — refreshing every few seconds while the agents work.</div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ runs list */
export function RunsPage({
  runId,
  setRunId,
  notify,
}: {
  runId: string | null;
  setRunId: (id: string | null) => void;
  notify: (m: string, bad?: boolean) => void;
}) {
  const runsQ = useQuery({
    queryKey: ["pm-runs"],
    queryFn: () => pp<any>("/api/runs?limit=50"),
    refetchInterval: 6000,
    enabled: !runId,
  });
  if (runId) return <RunDetail runId={runId} onBack={() => setRunId(null)} notify={notify} />;
  const items: any[] = runsQ.data?.items || [];
  return (
    <div className="ppx-runs">
      <div className="ppx-panel">
        <div className="ppx-section-head">
          <h3><FileText size={15} /> Runs</h3>
          <div className="ppx-row" style={{ gap: "0.4rem" }}>
            <span className="ppx-muted">{items.length} recorded</span>
            <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => void runsQ.refetch()}>
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
        </div>
        {runsQ.error && <div className="ppx-error">{String((runsQ.error as Error)?.message || runsQ.error)}</div>}
        {!items.length && !runsQ.isLoading && <div className="ppx-muted">No runs yet. Start an autonomous run from Overview.</div>}
        <div className="ppx-run-list">
          {items.map((r) => {
            const st = normRunStatus(r.status);
            const u = r.usage || {};
            return (
              <button key={r.id} type="button" className="ppx-run-row" onClick={() => setRunId(r.id)}>
                <div className="ppx-run-row-main">
                  <div className="ppx-row" style={{ gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}>
                    <span className="ppx-run-id">{r.id}</span>
                    <StatusPill status={st} />
                    {r.reportAvailable ? <span className="ppx-pill ppx-st-ok">report</span> : <span className="ppx-pill ppx-st-muted">no report</span>}
                  </div>
                  <div className="ppx-run-row-goal">{shortText(r.goal || "", 190)}</div>
                  <div className="ppx-run-row-meta">
                    <span>{fmtWhen(r.started_at)}</span>
                    <span>{fmtDur(r.durationMs ?? r.summary?.duration_ms)}</span>
                    <span>{r.agents ?? r.summary?.agents ?? 0} agents</span>
                    <span className="ppx-cost-inline">
                      <b>{fmtMoney(usageCost(u).vendor, { precise: true }) || "—"}</b> USD · {fmtNum(u.totalTokens)} tokens
                      {costBreakdown(u).length ? ` · ${costBreakdown(u).join(" · ")}` : ""}
                    </span>
                  </div>
                </div>
                <div className="ppx-run-row-outcomes">
                  <span><b>{r.open ?? 0}</b> open</span>
                  <span className="ppx-ok"><b>{r.verified ?? 0}</b> verified</span>
                  {r.fixed ? <span className="ppx-ok"><b>{r.fixed}</b> fixed</span> : null}
                  <span><b>{r.mitigated ?? 0}</b> mitigated</span>
                  <ChevronRight size={16} />
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
