import { useEffect, useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Activity, ChevronRight, Filter, RefreshCw, Search, X } from "lucide-react";
import { pp } from "../patchpilot";
import { fmtDur, fmtWhen, JsonBlock, shortText, StatusPill } from "./shared";
import { ToolCallDrawer } from "./Runs";
import "./patchpilot-pages.css";

const EVENT_TYPES = [
  "tool.called", "tool.completed", "agent.spawned", "agent.finished", "agents.spawn_batch", "agents.batch_completed",
  "run.started", "run.completed", "run.failed", "finding.status", "vulnerability.recorded", "service.analyzed",
  "graph.view.defined", "report.drafted", "report.generated", "webhook.ingested", "llm.warning",
];

function eventColor(type: string): string {
  if (type.startsWith("tool.")) return "#60a5fa";
  if (type.startsWith("agent")) return "#2ce5b5";
  if (type === "run.started" || type === "run.completed") return "#a78bfa";
  if (type === "run.failed") return "#f87171";
  if (type === "finding.status" || type === "vulnerability.recorded") return "#fb923c";
  if (type.startsWith("graph.") || type === "service.analyzed") return "#22d3ee";
  if (type.startsWith("report")) return "#34d399";
  if (type === "llm.warning") return "#facc15";
  return "#94a3b8";
}

function eventSummary(e: any): string {
  const p = e.payload || {};
  switch (e.type) {
    case "tool.called":
      return `${p.tool || "tool"} called · ${shortText(p.arguments || {}, 150)}`;
    case "tool.completed":
      return `${p.tool || "tool"} ${p.ok ? "succeeded" : "failed"} · ${fmtDur(p.durationMs)}${p.error ? ` · ${shortText(p.error, 120)}` : ""}`;
    case "tool.completed_blocked":
      return `${p.tool || "tool"} blocked`;
    case "agent.spawned":
      return `${p.role || "agent"} spawned${p.depth != null ? ` (depth ${p.depth})` : ""}`;
    case "agent.finished":
      return `${p.status || "finished"}${p.steps != null ? ` · ${p.steps} steps` : ""}${p.error ? ` · ${shortText(p.error, 120)}` : ""}`;
    case "agents.spawn_batch":
      return `spawn ${p.count || (p.roles || []).length} agents in parallel: ${(p.roles || []).join(", ")}`;
    case "agents.batch_completed":
      return `parallel batch finished · ${p.count || 0} agents${p.failed?.length ? ` (${p.failed.length} failed)` : ""} · ${fmtDur(p.durationMs)}`;
    case "run.started":
      return `run started · ${shortText(p.goal || "", 150)}`;
    case "run.completed":
      return `run completed · ${p.status || ""}`;
    case "run.failed":
      return `run failed · ${shortText(p.error || "", 160)}`;
    case "finding.status":
      return `${p.count || 0} finding(s) → ${p.status || ""}${p.verificationProvided ? " · with verification evidence" : " · no verification evidence"} · ${shortText(p.note || "", 120)}`;
    case "vulnerability.recorded":
      return `[${p.severity || "?"}] ${p.title || "vulnerability"}${p.service ? ` · service ${p.service}` : ""}`;
    case "service.analyzed":
      return `service ${p.service || ""} analysed · ${p.technologies || 0} tech · ${p.endpoints || 0} endpoints · ${p.codeFiles || 0} code · ${p.configFiles || 0} config · ${p.dependencies || 0} deps`;
    case "graph.view.defined":
      return `board "${p.title || p.name || p.viewKey}" · ${p.mode || "replace"} · ${p.nodeCount || 0} nodes · ${p.edgeCount || 0} links`;
    case "report.drafted":
      return `report drafted · ${p.title || ""} · ${p.source || ""}${p.error ? ` · ${shortText(p.error, 120)}` : ""}`;
    case "report.generated":
      return `report exported${p.error ? ` · error: ${shortText(p.error, 130)}` : ""}`;
    case "finding.status.corrected":
      return `${p.count || 0} finding(s) status corrected → ${p.to || "open"}${p.reason ? ` · ${shortText(p.reason, 130)}` : ""}`;
    case "webhook.ingested":
      return `${p.scanner || "scanner"} report ingested · ${p.total ?? "?"} findings`;
    case "llm.warning":
      return `LLM parse warning · ${shortText(p.warnings || "", 120)}`;
    default:
      return shortText(p, 170);
  }
}

function isFailure(e: any): boolean {
  const p = e.payload || {};
  if (e.type === "run.failed") return true;
  if (e.type === "tool.completed" && p.ok === false) return true;
  if (e.type === "agent.finished" && ["failed", "stopped_max_steps"].includes(String(p.status))) return true;
  return false;
}

export function ActivityLog() {
  const [runId, setRunId] = useState("all");
  const [agentId, setAgentId] = useState("all");
  const [type, setType] = useState("all");
  const [q, setQ] = useState("");
  const [failedOnly, setFailedOnly] = useState(false);
  const [selected, setSelected] = useState<any | null>(null);
  const [toolCallId, setToolCallId] = useState<number | null>(null);
  const [limit, setLimit] = useState(150);

  const runsQ = useQuery({ queryKey: ["pm-runs"], queryFn: () => pp<any>("/api/runs?limit=50"), refetchInterval: 10000 });
  const traceQ = useQuery({
    queryKey: ["pm-log-trace", runId],
    queryFn: () => pp<any>(`/api/runs/${encodeURIComponent(runId)}/trace`),
    enabled: runId !== "all",
  });
  const params = useMemo(() => {
    const sp = new URLSearchParams();
    sp.set("limit", String(limit));
    sp.set("order", "desc");
    if (runId !== "all") sp.set("run_id", runId);
    if (agentId !== "all") sp.set("agent_id", agentId);
    if (type !== "all") sp.set("type", type);
    if (q.trim()) sp.set("q", q.trim());
    if (failedOnly) sp.set("failed", "true");
    return sp.toString();
  }, [runId, agentId, type, q, failedOnly, limit]);

  const eventsQ = useQuery({
    queryKey: ["pm-events", params],
    queryFn: () => pp<any>(`/api/events?${params}`),
    refetchInterval: 5000,
  });
  useEffect(() => {
    setAgentId("all");
  }, [runId]);

  const events: any[] = eventsQ.data?.events || [];
  const runs: any[] = runsQ.data?.items || [];
  const agents: any[] = traceQ.data?.agents || [];

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setToolCallId(null);
        setSelected(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  function openEvent(e: any) {
    setSelected(e);
    const cid = e.payload?.toolCallId;
    if (e.type === "tool.completed" && typeof cid === "number") setToolCallId(cid);
  }

  return (
    <div className="ppx-activity">
      <div className="ppx-panel">
        <div className="ppx-section-head">
          <h3><Activity size={15} /> Activity log</h3>
          <span className="ppx-muted">Every real action recorded by the harness · click a row to see the exact output / payload</span>
        </div>
        <div className="ppx-filters">
          <label className="ppx-filter">
            <span><Filter size={11} /> Run</span>
            <select className="pp-select" value={runId} onChange={(e) => setRunId(e.target.value)}>
              <option value="all">All runs</option>
              {runs.map((r) => (
                <option key={r.id} value={r.id}>{r.id} · {r.status}</option>
              ))}
            </select>
          </label>
          <label className="ppx-filter">
            <span>Agent</span>
            <select className="pp-select" value={agentId} onChange={(e) => setAgentId(e.target.value)} disabled={runId === "all"}>
              <option value="all">All agents</option>
              {agents.map((a) => (
                <option key={a.id} value={a.id}>{a.role}{a.depth ? ` (d${a.depth})` : ""}</option>
              ))}
            </select>
          </label>
          <label className="ppx-filter">
            <span>Event type</span>
            <select className="pp-select" value={type} onChange={(e) => setType(e.target.value)}>
              <option value="all">All events</option>
              {EVENT_TYPES.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </label>
          <label className="ppx-filter ppx-filter-grow">
            <span><Search size={11} /> Search</span>
            <input className="pp-input" placeholder="Search tool, text, payload…" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          <label className="ppx-check">
            <input type="checkbox" checked={failedOnly} onChange={(e) => setFailedOnly(e.target.checked)} /> Failures only
          </label>
          <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => void eventsQ.refetch()}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
        {eventsQ.error && <div className="ppx-error">{String((eventsQ.error as Error)?.message || eventsQ.error)}</div>}
        <div className="ppx-event-list">
          {events.map((e) => (
            <button
              key={e.id}
              type="button"
              className={`ppx-event-row${isFailure(e) ? " failed" : ""}`}
              onClick={() => openEvent(e)}
            >
              <span className="ppx-event-time">{fmtWhen(e.created_at)}</span>
              <span className="ppx-event-run">{shortText(e.run_id || "system", 26)}</span>
              <span className="ppx-event-agent">{e.agentRole || (e.agent_id ? shortText(e.agent_id, 16) : "—")}</span>
              <span className="ppx-event-type" style={{ color: eventColor(e.type), borderColor: `${eventColor(e.type)}55`, background: `${eventColor(e.type)}14` }}>
                {e.type}
              </span>
              <span className="ppx-event-summary">{eventSummary(e)}</span>
              <ChevronRight size={13} className="ppx-event-chev" />
            </button>
          ))}
        </div>
        {!events.length && !eventsQ.isLoading && <div className="ppx-muted">No events match these filters.</div>}
        {events.length >= limit && (
          <div style={{ textAlign: "center", marginTop: 8 }}>
            <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => setLimit((n) => n + 150)}>
              Load older events
            </button>
          </div>
        )}
        <div className="ppx-muted ppx-small">
          Showing {events.length} event(s){eventsQ.isFetching ? " · updating…" : ""} · auto-refreshes every 5s
        </div>
      </div>

      {selected && toolCallId == null && (
        <div className="ppx-drawer-backdrop" onClick={() => setSelected(null)} role="presentation">
          <aside className="ppx-drawer" onClick={(e) => e.stopPropagation()} aria-label="Event details">
            <div className="ppx-drawer-head">
              <div>
                <span className="ppx-kicker">Event · exactly as recorded</span>
                <h3>{selected.type}</h3>
                <div className="ppx-muted">
                  {fmtWhen(selected.created_at)} · {selected.run_id || "system"} · {selected.agentRole || selected.agent_id || "system"}
                </div>
              </div>
              <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => setSelected(null)} aria-label="Close">
                <X size={14} />
              </button>
            </div>
            {selected.payload?.toolCallId && selected.type !== "tool.completed" && (
              <div className="ppx-drawer-section">
                <button type="button" className="pp-btn pp-btn-ghost pp-btn-sm" onClick={() => setToolCallId(Number(selected.payload.toolCallId))}>
                  Open exact tool call #{selected.payload.toolCallId}
                </button>
              </div>
            )}
            {selected.payload?.status && selected.type === "finding.status" && (
              <div className="ppx-drawer-section">
                <StatusPill status={selected.payload.status} /> <span className="ppx-muted">{selected.payload.count} finding(s)</span>
              </div>
            )}
            <div className="ppx-drawer-section">
              <div className="ppx-drawer-label">Exact event payload</div>
              <JsonBlock value={selected.payload} maxHeight={520} />
            </div>
            {selected.payload?.findingIds?.length > 0 && selected.type === "finding.status" && (
              <div className="ppx-muted ppx-small">
                {selected.payload.count} finding(s) updated · {selected.payload.verificationProvided ? "verification evidence supplied" : "no verification evidence supplied"}
              </div>
            )}
          </aside>
        </div>
      )}
      {toolCallId != null && <ToolCallDrawer callId={toolCallId} onClose={() => setToolCallId(null)} />}
    </div>
  );
}
