import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlugZap, ShieldCheck } from "lucide-react";
import {
  date,
  fetchCrowdStrike,
  fetchCrowdStrikeTest,
  human,
  startCrowdStrikeTest,
  type CrowdStrikeStatus,
  type CrowdStrikeTest,
} from "./api";
import { Notice } from "./Queue";

const ADMIN = new Set(["tenant_admin", "super_admin", "soc_manager"]);
const STATE: Record<
  CrowdStrikeStatus["state"],
  { label: string; tone?: "ok" | "warn" | "bad" }
> = {
  healthy: { label: "Healthy", tone: "ok" },
  degraded: { label: "Degraded", tone: "warn" },
  down: { label: "Unavailable", tone: "bad" },
  not_configured: { label: "Not connected" },
  unreported: { label: "Worker not reporting", tone: "warn" },
};

export function Chip({
  tone,
  children,
}: {
  tone?: "ok" | "warn" | "bad";
  children: React.ReactNode;
}) {
  return (
    <span
      className="status-chip"
      data-ok={tone === "ok" || undefined}
      data-tone={tone === "ok" ? undefined : tone}
    >
      {children}
    </span>
  );
}

/** Plain-language outcome of a Test Connection run. Never shows credentials (the worker never returns any). */
export function testSummary(t: CrowdStrikeTest): {
  tone: "ok" | "warn" | "bad";
  text: string;
} {
  if (t.state === "pending")
    return { tone: "warn", text: "Testing the Falcon API and MCP connection…" };
  if (t.state === "expired")
    return {
      tone: "bad",
      text: "The worker did not answer in time. Check that it is running.",
    };
  const r = t.result ?? {};
  if (r.error) return { tone: "bad", text: r.error };
  if (!r.api?.reachable)
    return {
      tone: "bad",
      text: r.api?.error ?? "The CrowdStrike connector is not reachable.",
    };
  const probe = r.api.probe;
  if (!probe?.ok)
    return {
      tone: "bad",
      text: `Falcon API failed at ${human(probe?.step ?? "unknown")}: ${probe?.reason ?? "no detail"}.`,
    };
  if (r.mcp?.enabled && r.mcp.falconConnected !== true)
    return {
      tone: "warn",
      text:
        "Falcon API OK. Falcon MCP " +
        (r.mcp.reachable
          ? "could not authenticate to Falcon."
          : (r.mcp.error ?? "is unreachable.")),
    };
  return {
    tone: "ok",
    text:
      "Falcon API authenticated and the alert query succeeded" +
      (r.mcp?.enabled ? "; Falcon MCP connected." : "."),
  };
}

function TestConnection({ csrf }: { csrf: string }) {
  const qc = useQueryClient();
  const [id, setId] = useState<string | null>(null);
  const start = useMutation({
    mutationFn: () => startCrowdStrikeTest(csrf),
    onSuccess: (r) => setId(r.id),
  });
  const run = useQuery({
    queryKey: ["crowdstrike-test", id],
    queryFn: () => fetchCrowdStrikeTest(id!),
    enabled: Boolean(id),
    refetchInterval: (q) =>
      q.state.data?.state === "pending" || !q.state.data ? 2000 : false,
  });
  const summary = run.data && testSummary(run.data);
  const finished = run.data?.state === "done";
  useEffect(() => {
    if (finished) void qc.invalidateQueries({ queryKey: ["crowdstrike"] });
  }, [finished, qc]);
  const busy =
    start.isPending ||
    run.data?.state === "pending" ||
    (Boolean(id) && !run.data);
  return (
    <div className="cs-test">
      <button
        className="btn-primary"
        disabled={busy}
        onClick={() => start.mutate()}
      >
        <PlugZap size={16} aria-hidden="true" />{" "}
        {busy ? "Testing…" : "Test connection"}
      </button>
      <p role="status" aria-live="polite" className="cs-test-result">
        {start.error ? (
          <Chip tone="bad">{(start.error as Error).message}</Chip>
        ) : (
          summary && <Chip tone={summary.tone}>{summary.text}</Chip>
        )}
      </p>
    </div>
  );
}

export function CrowdStrikeCard({
  csrf,
  role,
}: {
  csrf: string;
  role?: string;
}) {
  const q = useQuery({
    queryKey: ["crowdstrike"],
    queryFn: fetchCrowdStrike,
    refetchInterval: 30_000,
  });
  if (q.error)
    return <Notice error={q.error as Error} retry={() => void q.refetch()} />;
  const s = q.data;
  const meta = s && STATE[s.state];
  const api = s?.api?.api;
  const stream = s?.api?.eventStream;
  const tools = s?.mcp?.tools ?? [];
  return (
    <section
      className="ui-card"
      aria-label="CrowdStrike Falcon integration"
      id="crowdstrike"
    >
      <header className="ui-card-head">
        <div>
          <h2>CrowdStrike Falcon</h2>
          <p className="ui-card-sub">
            Read-only alert ingestion from the Falcon API and investigation
            context from the Falcon MCP server. No remediation, containment or
            other changes are ever made in Falcon.
          </p>
        </div>
        <div className="ui-card-actions">
          {meta && <Chip tone={meta.tone}>{meta.label}</Chip>}
          {s && ADMIN.has(role ?? "") && s.state !== "not_configured" && (
            <TestConnection csrf={csrf} />
          )}
        </div>
      </header>
      {!s ? (
        <p className="muted-note">Loading…</p>
      ) : s.state === "not_configured" ? (
        <p className="muted-note">
          Not connected. Set CROWDSTRIKE_ENABLED=true, FALCON_CLIENT_ID,
          FALCON_CLIENT_SECRET and FALCON_BASE_URL in .env, then restart. Add
          CROWDSTRIKE_MCP_ENABLED=true for Falcon context in investigations. See
          CONNECT.md.
        </p>
      ) : (
        <>
          <dl className="cs-grid">
            <div>
              <dt>Falcon API</dt>
              <dd>
                {s.api?.reachable ? (
                  api?.lastErrorAt &&
                  api.lastErrorAt > (api.lastSuccessAt ?? "") ? (
                    <Chip tone="warn">Failing</Chip>
                  ) : (
                    <Chip tone="ok">Available</Chip>
                  )
                ) : (
                  <Chip tone="bad">Unreachable</Chip>
                )}
              </dd>
              <small>
                {s.api?.cloud ?? s.api?.error ?? ""}
                {s.api?.memberCid ? " · MSSP child CID" : ""}
              </small>
            </div>
            <div>
              <dt>Last synchronization</dt>
              <dd>
                {date(s.collector?.lastSuccess ?? api?.lastSuccessAt ?? null)}
              </dd>
              <small>
                {s.collector?.failures
                  ? `${s.collector.failures} failed poll(s) in a row`
                  : s.api?.pollIntervalSeconds
                    ? `Every ${s.api.pollIntervalSeconds}s`
                    : ""}
              </small>
            </div>
            <div>
              <dt>Alerts ingested</dt>
              <dd>{s.alerts.total.toLocaleString()}</dd>
              <small>
                {s.alerts.last24h} in 24h · {s.alerts.openCases} open case(s)
              </small>
            </div>
            <div>
              <dt>Event stream</dt>
              <dd>
                {stream?.enabled ? (
                  <Chip tone={stream.state === "connected" ? "ok" : "warn"}>
                    {human(stream.state)}
                  </Chip>
                ) : (
                  "Off"
                )}
              </dd>
              <small>
                {stream?.enabled
                  ? (stream.lastError ??
                    `${stream.detections} detection event(s)`)
                  : "Polling only"}
              </small>
            </div>
            <div>
              <dt>API rate limit</dt>
              <dd>
                {api?.rateLimit.remaining != null
                  ? `${api.rateLimit.remaining} / ${api.rateLimit.limit ?? "?"}`
                  : "—"}
              </dd>
              <small>{api ? `${api.retries} retried request(s)` : ""}</small>
            </div>
            <div>
              <dt>Falcon MCP</dt>
              <dd>
                {!s.mcp?.enabled ? (
                  "Off"
                ) : s.mcp.reachable ? (
                  <Chip tone="ok">Connected</Chip>
                ) : (
                  <Chip tone="bad">Unavailable</Chip>
                )}
              </dd>
              <small>
                {s.mcp?.enabled
                  ? `${s.alerts.casesWithFalconContext} case(s) enriched`
                  : "Set CROWDSTRIKE_MCP_ENABLED=true"}
              </small>
            </div>
          </dl>
          {s.api?.api?.lastError && (
            <p className="field-error">Last API error: {s.api.api.lastError}</p>
          )}
          {s.mcp?.error && <p className="field-error">{s.mcp.error}</p>}
          {tools.length > 0 && (
            <>
              <h3 className="cs-sub">
                <ShieldCheck size={15} aria-hidden="true" /> Read-only MCP tools
                available to L1, L2 and L3
              </h3>
              <ul className="cs-tools">
                {tools.map((t) => (
                  <li key={t.name}>
                    <Chip
                      tone={
                        t.state === "available"
                          ? "ok"
                          : t.state === "missing"
                            ? "warn"
                            : "bad"
                      }
                    >
                      {t.name.replace(/^falcon_/, "")} · {human(t.state)}
                    </Chip>
                  </li>
                ))}
              </ul>
            </>
          )}
          <p className="muted-note">
            Falcon API alerts and Falcon MCP context are the same CrowdStrike
            telemetry, so neither counts as independent verification. Reported{" "}
            {date(s.reportedAt)}.
          </p>
        </>
      )}
    </section>
  );
}
