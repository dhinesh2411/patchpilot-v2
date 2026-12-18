import { ArrowRight, Database, FileText } from "lucide-react";
import { type Investigation } from "./api";
import { redactSecrets } from "./redact";
export function Provenance({
  data,
  evidence,
  report,
}: {
  data: Investigation;
  evidence: (id: string) => void;
  report: (id: string) => void;
}) {
  const byId = new Map(data.evidence.map((e) => [e.id, e]));
  const links = data.reports.flatMap((r) =>
    r.evidenceIds.flatMap((id) => {
      const e = byId.get(id);
      return e ? [{ record: e, report: r }] : [];
    }),
  );
  if (!links.length) return null;
  return (
    <section className="panel">
      <h2>Evidence relationships</h2>
      <ul className="relations">
        {links.map((l) => (
          <li key={l.report.id + "-" + l.record.id}>
            <button onClick={() => evidence(l.record.id)}>
              <Database size={15} />
              <span>
                {redactSecrets(l.record.source)}
                <small>{l.record.id}</small>
              </span>
            </button>
            <span className="edge-label">
              cited by
              <ArrowRight size={13} />
            </span>
            <button onClick={() => report(l.report.id)}>
              <FileText size={15} />
              <span>{redactSecrets(l.report.title)}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
