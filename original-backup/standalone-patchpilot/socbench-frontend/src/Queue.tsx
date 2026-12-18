import {
  AlertTriangle,
  ChevronRight,
  FolderSearch,
  GitBranch,
} from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import {
  api,
  levels,
  human,
  date,
  casePath,
  fetchWorkflowOverview,
  type CaseList,
  type Overview,
} from "./api";
import { redactSecrets } from "./redact";
import { StagePill } from "./WorkflowWorkbench";
export function Badge({ value }: { value: string }) {
  return (
    <span className={"badge " + value.replace(/[^a-z_]/gi, "")}>
      {human(value)}
    </span>
  );
}
export function Notice({ error, retry }: { error: Error; retry: () => void }) {
  return (
    <div role="alert" className="notice error">
      <AlertTriangle size={18} />
      <span>{error.message}</span>
      <button onClick={retry}>Retry</button>
    </div>
  );
}
export function Queue({
  initialSeverity = "",
  initialQuery = "",
  initialStatus = "",
}: {
  initialSeverity?: string;
  initialQuery?: string;
  initialStatus?: string;
} = {}) {
  const [query, setQuery] = useState(initialQuery),
    [search, setSearch] = useState(initialQuery),
    [sev, setSev] = useState(initialSeverity),
    [status, setStatus] = useState(initialStatus),
    [offset, setOffset] = useState(0);
  // Search as the analyst types, once they pause, without a request per keystroke.
  useEffect(() => {
    const next = search.trim();
    if (next === query) return;
    const timer = setTimeout(() => {
      setQuery(next);
      setOffset(0);
    }, 350);
    return () => clearTimeout(timer);
  }, [search, query]);
  const metrics = useQuery({
    queryKey: ["overview"],
    queryFn: () => api<Overview>("/overview"),
    refetchInterval: 15000,
  });
  const pageSize = 20;
  const args = new URLSearchParams({
    limit: String(pageSize),
    offset: String(offset),
  });
  if (query) args.set("q", query);
  if (sev) args.set("severity", sev);
  if (status) args.set("status", status);
  const list = useQuery({
    queryKey: ["queue", args.toString()],
    queryFn: () => api<CaseList>("/cases?" + args),
    refetchInterval: 15000,
  });
  const wfOverview = useQuery({
    queryKey: ["workflow-overview"],
    queryFn: fetchWorkflowOverview,
    refetchInterval: 15000,
  });
  const stageByCaseId = new Map(
    (wfOverview.data?.cases ?? []).map((x) => [x.id, x.workflowStage]),
  );
  function submit(e: FormEvent) {
    e.preventDefault();
    setQuery(search.trim());
    setOffset(0);
  }
  const readings = [
    { title: "Open cases", value: metrics.data?.open, lead: true },
    {
      title: "Critical severity",
      value: metrics.data?.critical,
      tone: (metrics.data?.critical ?? 0) > 0 ? "bad" : undefined,
    },
    { title: "Total investigations", value: metrics.data?.total },
    { title: "Closed cases", value: metrics.data?.closed },
  ];
  return (
    <>
      <div className="pagehead" data-reveal="">
        <div>
          <h1>Investigations</h1>
        </div>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "center",
            gap: 12,
          }}
        >
          <a className="download" href="#/workflow">
            <GitBranch size={14} aria-hidden="true" />
            Alert workflow studio
          </a>
          {list.data && (
            <span className="measured">
              {list.data.total}{" "}
              {list.data.total === 1 ? "case in view" : "cases in view"}
            </span>
          )}
        </div>
      </div>
      {metrics.error ? (
        <Notice error={metrics.error} retry={() => void metrics.refetch()} />
      ) : (
        <div
          className="telemetry-strip"
          aria-label="Investigation summary"
          data-reveal=""
        >
          {readings.map(({ title, value, lead, tone }) => (
            <div
              key={title}
              className={
                "telemetry-cell" +
                (lead ? " is-lead" : "") +
                (tone ? " tone-" + tone : "")
              }
            >
              <span className="telemetry-label">{title}</span>
              <strong className="telemetry-value">{value ?? "—"}</strong>
            </div>
          ))}
        </div>
      )}
      <section
        className={
          "panel ledger" + (list.isPlaceholderData ? " is-refreshing" : "")
        }
        data-reveal=""
        aria-busy={list.isFetching}
      >
        <div className="ledger-bar">
          <div className="ledger-title">
            <h2>Case queue</h2>
            <span className="measured">
              {list.data ? list.data.total + " matching" : ""}
            </span>
          </div>
          <div className="tools">
            <form onSubmit={submit}>
              <input
                aria-label="Search investigations"
                type="search"
                placeholder="Search title, entity, or source"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
              <button>Search</button>
            </form>
            <select
              aria-label="Filter severity"
              value={sev}
              onChange={(e) => {
                setSev(e.target.value);
                setOffset(0);
              }}
            >
              <option value="">All severities</option>
              {levels.map((l) => (
                <option key={l} value={l}>
                  {human(l)}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter status"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value);
                setOffset(0);
              }}
            >
              <option value="">All statuses</option>
              {["queued", "investigating", "escalated", "closed"].map((l) => (
                <option key={l} value={l}>
                  {human(l)}
                </option>
              ))}
            </select>
          </div>
        </div>
        {list.isPending ? (
          <div
            className="queue-skeleton"
            role="status"
            aria-label="Loading case queue"
          >
            {Array.from({ length: 8 }, (_, i) => (
              <div className="skeleton" key={i} />
            ))}
          </div>
        ) : list.error ? (
          <Notice error={list.error} retry={() => void list.refetch()} />
        ) : !list.data.items.length ? (
          <div className="empty">
            <FolderSearch size={24} />
            <h3>
              {query || sev || status
                ? "No matching investigations"
                : "No investigations yet"}
            </h3>
            <p>
              {query || sev || status
                ? "Adjust the search, severity or status filter."
                : "Cases appear when a configured source delivers an alert."}
            </p>
          </div>
        ) : (
          <div className="tablewrap">
            <table>
              <thead>
                <tr>
                  {[
                    "Case",
                    "Severity",
                    "Status",
                    "Workflow stage",
                    "Updated (UTC)",
                    "",
                  ].map((t) => (
                    <th key={t}>{t}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((c) => {
                  const stageBadge = stageByCaseId.get(c.id);
                  return (
                    <tr key={c.id} data-severity={c.severity}>
                      <td>
                        <a className="caselink" href={"#" + casePath(c.id)}>
                          {redactSecrets(c.title)}
                        </a>
                        <small className="measured">
                          {redactSecrets(c.entity || c.source)}
                        </small>
                      </td>
                      <td>
                        <Badge value={c.severity} />
                      </td>
                      <td>{human(c.status)}</td>
                      <td>
                        {stageBadge ? (
                          <StagePill badge={stageBadge} />
                        ) : (
                          <span className="subtle">{human(c.status)}</span>
                        )}
                      </td>
                      <td className="measured">{date(c.updatedAt)}</td>
                      <td className="cell-action">
                        <a
                          className="row-open"
                          aria-label={"Open " + redactSecrets(c.title)}
                          href={"#" + casePath(c.id)}
                        >
                          <ChevronRight size={16} />
                        </a>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {list.data && (offset > 0 || list.data.total > pageSize) && (
          <footer className="pager">
            <button
              disabled={!offset}
              onClick={() => setOffset(Math.max(0, offset - pageSize))}
            >
              Previous
            </button>
            <span className="measured">
              Page {1 + Math.floor(offset / pageSize)}
            </span>
            <button
              disabled={offset + pageSize >= list.data.total}
              onClick={() => setOffset(offset + pageSize)}
            >
              Next
            </button>
          </footer>
        )}
      </section>
    </>
  );
}
