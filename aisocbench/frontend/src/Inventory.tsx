import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, date, human } from "./api";
import { Badge, Notice } from "./Queue";
type Inventory = {
  agents: { id: string; name: string; state: string; responsibility: string }[];
  connectors: { name: string; state: string; bindings: number | null }[];
  policy: {
    localSessionRevocation: string;
    closureRuleBindings: number | null;
    voiceScheduleCovered: boolean | null;
  };
  workerReportedAt: string | null;
  notifierReportedAt: string | null;
};
export function PolicyInventory({
  embedded = false,
}: { embedded?: boolean } = {}) {
  const q = useQuery({
    queryKey: ["inventory"],
    queryFn: () => api<Inventory>("/inventory"),
    refetchInterval: 30000,
  });
  const d = q.data;
  return (
    <>
      {!embedded && (
        <div className="pagehead">
          <div>
            <h1>Agents &amp; policies</h1>
          </div>
        </div>
      )}
      {q.error ? (
        <Notice error={q.error} retry={() => void q.refetch()} />
      ) : !d ? (
        <p role="status">Loading policy inventory…</p>
      ) : (
        <>
          <section className="panel">
            <h2>Agent assignments</h2>
            <p>
              Configuration for this tenant. Execution history is available in
              the <a href="#/operations">operations monitor</a>.
            </p>
            <div className="tablewrap">
              <table>
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Responsibility</th>
                    <th>Binding</th>
                  </tr>
                </thead>
                <tbody>
                  {d.agents.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <b>{a.name}</b>
                      </td>
                      <td>{a.responsibility}</td>
                      <td>
                        <Badge value={a.state} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
          <div className="detailgrid">
            <section className="panel">
              <h2>Connector bindings</h2>
              <div className="tablewrap">
                <table>
                  <thead>
                    <tr>
                      <th>Connector</th>
                      <th>State</th>
                      <th>Bindings</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.connectors.map((c) => (
                      <tr key={c.name}>
                        <td>{c.name}</td>
                        <td>{human(c.state)}</td>
                        <td>{c.bindings ?? "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
            <section className="panel">
              <h2>Policy controls</h2>
              <dl>
                {[
                  [
                    "Console session revocation",
                    human(d.policy.localSessionRevocation),
                  ],
                  [
                    "Automatic closure rule bindings",
                    d.policy.closureRuleBindings ?? "Unreported",
                  ],
                  [
                    "On-call schedule",
                    d.policy.voiceScheduleCovered === null
                      ? "Unreported"
                      : d.policy.voiceScheduleCovered
                        ? "Covered now"
                        : "No current assignment",
                  ],
                  [
                    "Worker configuration reported",
                    d.workerReportedAt
                      ? date(d.workerReportedAt) + " UTC"
                      : "Unreported",
                  ],
                  [
                    "Notification routes reported",
                    d.notifierReportedAt
                      ? date(d.notifierReportedAt) + " UTC"
                      : "Unreported",
                  ],
                ].map(([key, val]) => (
                  <div key={key}>
                    <dt>{key}</dt>
                    <dd>{val}</dd>
                  </div>
                ))}
              </dl>
            </section>
          </div>
        </>
      )}
    </>
  );
}
type Entry = { id: number; actor: string; action: string; at: string };
export function Audit({ embedded = false }: { embedded?: boolean }) {
  const [query, setQuery] = useState("");
  const feed = useQuery({
    queryKey: ["audit"],
    queryFn: () => api<{ items: Entry[] }>("/audit"),
    refetchInterval: 15000,
  });
  const matches =
    feed.data?.items.filter((e) =>
      (e.action + " " + e.actor)
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
    ) ?? [];
  return (
    <>
      {!embedded && (
        <div className="pagehead">
          <div>
            <h1>Audit log</h1>
          </div>
        </div>
      )}
      <section className="panel">
        <h2>Recent workspace activity</h2>
        <div className="tools">
          <input
            type="search"
            aria-label="Filter audit records"
            placeholder="Filter action or actor"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <small>Latest 100 records</small>
        </div>
        {feed.error ? (
          <Notice error={feed.error} retry={() => void feed.refetch()} />
        ) : feed.isPending ? (
          <p role="status">Loading audit records…</p>
        ) : !matches.length ? (
          <p className="empty">No matching activity.</p>
        ) : (
          <div className="tablewrap">
            <table>
              <thead>
                <tr>
                  <th>Action</th>
                  <th>Actor</th>
                  <th>Time (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {matches.map((e) => (
                  <tr key={e.id}>
                    <td>{human(e.action)}</td>
                    <td className="mono">{e.actor}</td>
                    <td>{date(e.at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
