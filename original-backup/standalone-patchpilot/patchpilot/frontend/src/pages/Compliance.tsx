import { BadgeCheck, Building2, Download, FileBarChart, ShieldCheck, TriangleAlert } from 'lucide-react';
import { downloadJson, useApi } from '../api';
import { Card, Empty, ErrorBox, Loader, Meter, StatusPill, cx, fmtDateTime, fmtPct } from '../ui';

export default function Compliance({ tick }: { tick: number }) {
  const { data, error } = useApi<any>('/api/compliance', tick);
  const { data: report, error: reportError } = useApi<any>('/api/reports/executive', tick);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loader label="Loading compliance posture…" />;
  const s = data.summary;

  return (
    <div className="stack">
      <div className="kpi-grid compact four">
        <div className="kpi kpi-green">
          <div className="kpi-top"><span className="kpi-label">Patch compliance</span><span className="kpi-icon"><ShieldCheck size={16} /></span></div>
          <div className="kpi-value">{fmtPct(s.compliancePct)}</div>
          <div className="kpi-sub">{s.closed} of {s.findings} findings remediated</div>
          <Meter value={s.compliancePct} tone="green" />
        </div>
        <div className="kpi kpi-sky">
          <div className="kpi-top"><span className="kpi-label">Assets in scope</span><span className="kpi-icon"><Building2 size={16} /></span></div>
          <div className="kpi-value">{s.assets}</div>
          <div className="kpi-sub">asset-level compliance tracked below</div>
        </div>
        <div className="kpi kpi-amber">
          <div className="kpi-top"><span className="kpi-label">Open items</span><span className="kpi-icon"><TriangleAlert size={16} /></span></div>
          <div className="kpi-value">{s.open}</div>
          <div className="kpi-sub">awaiting remediation or approval</div>
        </div>
        <div className="kpi kpi-violet">
          <div className="kpi-top"><span className="kpi-label">Risk reduction</span><span className="kpi-icon"><BadgeCheck size={16} /></span></div>
          <div className="kpi-value">{fmtPct(report?.kpis?.riskReductionPct)}</div>
          <div className="kpi-sub">{report?.kpis?.verifiedRiskReduced ?? '—'} risk points retired</div>
          <Meter value={report?.kpis?.riskReductionPct || 0} tone="violet" />
        </div>
      </div>

      <div className="cols-12">
        <Card className="span-6" title="Regulatory control mapping" subtitle="Coverage derived from verified & mitigated findings" icon={<ShieldCheck size={16} />}>
          <div className="fw-list">
            {data.frameworks.map((f: any) => (
              <div className="fw-row" key={f.id}>
                <div className="fw-main">
                  <div className="fw-id">{f.id} <span className="mono muted small">· {f.control}</span></div>
                  <div className="muted small">{f.description}</div>
                  <Meter value={f.coveragePct} tone="green" />
                </div>
                <div className="fw-pct">{fmtPct(f.coveragePct)}</div>
              </div>
            ))}
          </div>
        </Card>

        <Card className="span-6" title="Compliance by environment" subtitle="Findings remediated per environment" icon={<Building2 size={16} />}>
          <div className="env-list">
            {data.byEnvironment.map((e: any) => (
              <div className="env-row" key={e.environment}>
                <div className="env-head">
                  <span className="cap mono">{e.environment}</span>
                  <span className="muted small">{e.closed}/{e.total} closed</span>
                  <b>{fmtPct(e.compliancePct)}</b>
                </div>
                <Meter value={e.compliancePct} tone={e.compliancePct >= 70 ? 'green' : e.compliancePct >= 40 ? 'amber' : 'red'} height={8} />
              </div>
            ))}
          </div>
          {data.incidents.length > 0 && (
            <div className="incident-box">
              <div className="incident-title"><TriangleAlert size={14} /> Open remediation incidents ({data.incidents.length})</div>
              {data.incidents.map((i: any) => (
                <div className="incident-row" key={i.id}>
                  <span className="mono">{i.cve}</span> on <b>{i.hostname}</b> · <StatusPill status={i.status} /> <span className="muted small">failure: {i.failureClass || 'n/a'}</span>
                  <div className="muted small">Fallback recommendation: {i.fallback}</div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card pad={false} title="Asset-level patch compliance" subtitle="Worst first — owners, open critical/high items and last verified patch time" icon={<Building2 size={16} />}>
        <div className="tbl-wrap">
          <table className="tbl">
            <thead>
              <tr><th>Asset</th><th>Environment</th><th>Owner / BU</th><th style={{ width: 120 }}>Findings</th><th style={{ width: 120 }}>Open crit/high</th><th style={{ width: 170 }}>Compliance</th><th style={{ width: 90 }}>KEV open</th><th>Last patched</th></tr>
            </thead>
            <tbody>
              {data.byAsset.map((a: any) => (
                <tr key={a.assetId}>
                  <td><div className="mono">{a.hostname}</div><div className="muted small">{a.os}</div></td>
                  <td><span className={cx('env-tag', `env-${a.environment}`)}>{a.environment}</span></td>
                  <td><div className="small">{a.owner}</div><div className="muted small">{a.businessUnit}</div></td>
                  <td>{a.verified + a.mitigated + a.awaitingApproval + a.deferred + a.open + a.failed}/{a.total}</td>
                  <td><b className={a.openCriticalHigh ? 'c-red' : 'c-green'}>{a.openCriticalHigh}</b></td>
                  <td>
                    <div className="comp-cell">
                      <Meter value={a.compliancePct} tone={a.compliancePct >= 70 ? 'green' : a.compliancePct >= 40 ? 'amber' : 'red'} height={7} />
                      <span className="mono small">{fmtPct(a.compliancePct)}</span>
                    </div>
                  </td>
                  <td><b className={a.kevOpen ? 'c-red' : ''}>{a.kevOpen}</b></td>
                  <td className="muted small">{a.lastPatchedAt ? fmtDateTime(a.lastPatchedAt) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <div className="cols-12">
        <Card className="span-6" title="Recently verified remediations" subtitle="Closed-loop evidence captured for each change" icon={<BadgeCheck size={16} />}>
          {data.verifiedRecent.length === 0 ? (
            <Empty text="No verified remediations yet — run the autonomous remediation from the header." />
          ) : (
            <div className="verified-list">
              {data.verifiedRecent.map((v: any) => (
                <div className="verified-row" key={v.id}>
                  <div className="verified-main">
                    <span className="mono">{v.cve}</span> <span className="muted">·</span> {v.hostname}
                    <div className="muted small mono">{v.package} → <span className="c-green">{v.targetVersion}</span></div>
                  </div>
                  <div className="verified-side">
                    <span className="mono small">{fmtDateTime(v.closedAt)}</span>
                    <StatusPill status="verified" />
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card className="span-6" title="Automated executive report" subtitle={report ? `Generated ${fmtDateTime(report.generatedAt)}` : reportError ? 'LLM narrative unavailable' : 'Building…'} icon={<FileBarChart size={16} />}
          action={report && <button className="btn primary sm" onClick={() => downloadJson('patchpilot-executive-report.json', report)}><Download size={13} /> Download JSON</button>}>
          {reportError ? (
            <ErrorBox error={reportError} />
          ) : !report ? (
            <Loader />
          ) : (
            <>
              <div className="narrative">
                {report.narrative.map((p: string, i: number) => (
                  <p key={i}>{p}</p>
                ))}
              </div>
              <div className="muted small" style={{ marginBottom: 8 }}>
                Narrative source: <b>{report.narrativeSource || 'deterministic'}</b>
                {report.llm?.provider ? ` · provider ${report.llm.provider}${report.llm.model ? ` · model ${report.llm.model}` : ''}` : ''}
              </div>
              <div className="mini-kpis">
                <div><span>MTTR</span><b>{report.kpis.mttrHours ?? '—'}h</b></div>
                <div><span>Open</span><b>{report.kpis.open}</b></div>
                <div><span>Verified</span><b>{report.kpis.verified}</b></div>
                <div><span>Pending approvals</span><b>{report.kpis.awaitingApproval}</b></div>
                <div><span>KEV open</span><b>{report.kpis.kevOpen}</b></div>
                <div><span>SLA breached</span><b>{report.kpis.slaBreached}</b></div>
              </div>
            </>
          )}
          <p className="muted small" style={{ marginTop: 10 }}>The executive report aggregates live KPIs, top residual risks, regulatory control coverage and closed-loop verification evidence. Saved as JSON for downstream reporting.</p>
        </Card>
      </div>
    </div>
  );
}
