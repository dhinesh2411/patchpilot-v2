import { useQuery } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { SearchCheck } from "lucide-react";
import { api, casePath, date, type Session } from "./api";
import { Notice } from "./Queue";

import { redactSecrets } from "./redact";

export { redactSecrets };

type ResearchReport = {
  id: string;
  kind: "hunt" | "intel"; // only Threat Intel reports are shown
  prompt: string;
  summary: string;
  createdAt: string;
  limitations: string[];
  assessment?: {
    status: string;
    model: string;
    summary?: string;
    findings?: { type: string; text: string; evidenceIds: string[] }[];
    gaps?: string[];
    usage?: { inputTokens: number; outputTokens: number };
  };
  externalSources?: {
    provider: string;
    indicator: string;
    kind: string;
    url: string;
    queriedAt: string;
    status: string;
    counts?: Record<string, number>;
    lastAnalysisAt?: string;
  }[];
  items: {
    id: string;
    caseId: string;
    source: string;
    detail: string;
    observedAt: string;
  }[];
};
const INTEL_EXAMPLES = [
  "Sightings of 203.0.113.50 in collected evidence",
  "Command-and-control domains contacted by endpoints",
  "Ransomware precursor activity across hosts",
];
const kind = "intel";
export function Research({ session }: { session: Session }) {
  const [prompt, setPrompt] = useState(""),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [initialSelection, setSelected] = useState<ResearchReport | null>(null);
  const history = useQuery({
    queryKey: ["research"],
    queryFn: () => api<{ items: ResearchReport[] }>("/research"),
  });
  const reports = history.data?.items.filter((r) => r.kind === kind) ?? [];
  const selected =
    reports.find((r) => r.id === initialSelection?.id) ?? initialSelection;
  const canRun = [
    "super_admin",
    "tenant_admin",
    "soc_manager",
    "soc_analyst",
    "intelligence_analyst",
  ].includes(session.user.role);
  async function run(e: FormEvent) {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const result = await api<ResearchReport>("/research", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": session.csrfToken,
        },
        body: JSON.stringify({ kind, prompt: prompt.trim() }),
      });
      setSelected(result);
      await history.refetch();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Research failed.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Threat Intel</h1>
          <p className="page-sub">
            Correlate an indicator or research objective against tenant
            sightings and configured providers without unsupported attribution.
          </p>
        </div>
      </div>
      <div className="detailgrid">
        <div>
          {canRun && (
            <section className="panel">
              <form onSubmit={run} className="research-form">
                <label>
                  Indicator or research objective
                  <textarea
                    rows={3}
                    value={prompt}
                    onChange={(e) => setPrompt(e.target.value)}
                    maxLength={500}
                    required
                    placeholder="Find sightings of an indicator in collected evidence"
                  />
                </label>
                <div
                  className="prompt-chips"
                  role="group"
                  aria-label="Example objectives"
                >
                  {INTEL_EXAMPLES.map((x) => (
                    <button
                      type="button"
                      key={x}
                      className="chip-btn"
                      onClick={() => setPrompt(x)}
                    >
                      {x}
                    </button>
                  ))}
                </div>
                {error && (
                  <p className="error" role="alert">
                    {error}
                  </p>
                )}
                <button
                  className="primary"
                  disabled={busy || prompt.trim().length < 2}
                >
                  {busy ? "Searching tenant evidence…" : "Run research"}
                </button>
                {busy && <span className="scanbar" aria-hidden="true" />}
              </form>
            </section>
          )}
          {selected ? (
            <section className="panel">
              <div className="sectiontitle">
                <SearchCheck size={18} />
                <h2>{redactSecrets(selected.prompt)}</h2>
              </div>
              <small>{date(selected.createdAt)} UTC</small>
              <p>{redactSecrets(selected.summary)}</p>
              <a
                className="download"
                href={
                  "/api/research/" +
                  encodeURIComponent(selected.id) +
                  "/report.pdf"
                }
                download
              >
                Download research PDF
              </a>
              {selected.externalSources?.map((s) => (
                <article className="record" key={s.provider + s.indicator}>
                  <div className="recordhead">
                    <h3>{s.provider}</h3>
                    <small>{s.status.replaceAll("_", " ")}</small>
                  </div>
                  <p>
                    {s.kind} · {s.indicator}
                  </p>
                  <small>Queried {date(s.queriedAt)} UTC</small>
                  {s.lastAnalysisAt && (
                    <small>Last analysis {date(s.lastAnalysisAt)} UTC</small>
                  )}
                  {s.counts && (
                    <dl>
                      {Object.entries(s.counts).map(([label, count]) => (
                        <div key={label}>
                          <dt>{label}</dt>
                          <dd>{count}</dd>
                        </div>
                      ))}
                    </dl>
                  )}
                  {/^https:\/\/(?:www\.)?virustotal\.com\//i.test(s.url) && (
                    <a href={s.url} rel="noopener noreferrer" target="_blank">
                      View provider record
                    </a>
                  )}
                </article>
              ))}
              {selected.assessment && (
                <article className="record">
                  <h3>Model assessment</h3>
                  <small>
                    {redactSecrets(selected.assessment.model)} ·{" "}
                    {selected.assessment.status.replaceAll("_", " ")}
                  </small>
                  <p>{redactSecrets(selected.assessment.summary)}</p>
                  {selected.assessment.findings?.map((f, index) => (
                    <div className="record" key={index}>
                      <strong>{f.type}</strong>
                      <p>{redactSecrets(f.text)}</p>
                      <div className="refs">
                        {f.evidenceIds.map((id) => (
                          <button
                            key={id}
                            onClick={() =>
                              document
                                .getElementById("research-source-" + id)
                                ?.scrollIntoView({ block: "center" })
                            }
                          >
                            {id}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                  {selected.assessment.gaps?.map((g) => (
                    <p key={g}>{redactSecrets(g)}</p>
                  ))}
                  {selected.assessment.usage && (
                    <small>
                      Input tokens {selected.assessment.usage.inputTokens} ·
                      Output tokens {selected.assessment.usage.outputTokens}
                    </small>
                  )}
                </article>
              )}
              {selected.items.map((item) => (
                <article
                  className="record"
                  key={item.id}
                  id={"research-source-" + item.id}
                >
                  <a href={"#" + casePath(item.caseId)}>
                    {redactSecrets(item.source)}
                  </a>
                  <p>{redactSecrets(item.detail)}</p>
                  <small>{date(item.observedAt)} UTC</small>
                </article>
              ))}
              <div className="record">
                <h3>Research limits</h3>
                {selected.limitations.map((l) => (
                  <p key={l}>{redactSecrets(l)}</p>
                ))}
              </div>
            </section>
          ) : (
            <section className="panel empty">
              <SearchCheck />
              <h3>Threat Intel findings</h3>
              <p>
                {canRun
                  ? "Run a Threat Intel query or open a saved report."
                  : "Open a saved Threat Intel report to review its evidence."}
              </p>
            </section>
          )}
        </div>
        <aside className="panel">
          <h2>Saved reports</h2>
          {history.isPending ? (
            <p role="status">Loading reports…</p>
          ) : history.error ? (
            <Notice
              error={history.error}
              retry={() => void history.refetch()}
            />
          ) : !reports.length ? (
            <p className="empty">No saved Threat Intel reports.</p>
          ) : (
            reports.map((r) => (
              <article className="record" key={r.id}>
                <button onClick={() => setSelected(r)}>
                  {redactSecrets(r.prompt)}
                </button>
                <small>{date(r.createdAt)} UTC</small>
              </article>
            ))
          )}
        </aside>
      </div>
    </>
  );
}
