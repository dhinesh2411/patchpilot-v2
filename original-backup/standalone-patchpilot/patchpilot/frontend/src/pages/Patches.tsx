import { Boxes, CircleAlert, GitBranch, PackageCheck, RefreshCw } from 'lucide-react';
import { useApi } from '../api';
import { Card, Empty, ErrorBox, Loader, StatusPill, cx } from '../ui';

export default function Patches({ tick }: { tick: number }) {
  const { data, error } = useApi<any>('/api/patches', tick);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loader label="Loading patch catalog…" />;
  const { patches, unavailable, superseded, counts } = data;

  return (
    <div className="stack">
      <div className="kpi-grid compact four">
        <div className="kpi kpi-green">
          <div className="kpi-top"><span className="kpi-label">Catalog entries</span><span className="kpi-icon"><PackageCheck size={16} /></span></div>
          <div className="kpi-value">{counts.catalog}</div>
          <div className="kpi-sub">fixed builds correlated to findings</div>
        </div>
        <div className="kpi kpi-amber">
          <div className="kpi-top"><span className="kpi-label">Available to apply</span><span className="kpi-icon"><Boxes size={16} /></span></div>
          <div className="kpi-value">{counts.available}</div>
          <div className="kpi-sub">compatible, snapshot-backed patches</div>
        </div>
        <div className="kpi kpi-sky">
          <div className="kpi-top"><span className="kpi-label">Applied / verified</span><span className="kpi-icon"><RefreshCw size={16} /></span></div>
          <div className="kpi-value">{counts.applied}</div>
          <div className="kpi-sub">no open findings remain on this build</div>
        </div>
        <div className="kpi kpi-red">
          <div className="kpi-top"><span className="kpi-label">No vendor patch</span><span className="kpi-icon"><CircleAlert size={16} /></span></div>
          <div className="kpi-value">{counts.unavailableFindings}</div>
          <div className="kpi-sub">compensating controls auto-applied</div>
        </div>
      </div>

      <Card pad={false} title="Patch catalog & intelligence" subtitle="Availability, fixed versions, compatibility, supersedence and rollback notes" icon={<GitBranch size={16} />}>
        {patches.length === 0 ? (
          <Empty text="No patches in the catalog." />
        ) : (
          <div className="patch-grid">
            {patches.map((p: any) => (
              <div className={cx('patch-card', `patch-${p.status}`)} key={p.id}>
                <div className="patch-head">
                  <div>
                    <div className="patch-pkg mono">{p.package}</div>
                    <div className="muted small">{p.packageManager} · {p.kind}</div>
                  </div>
                  <StatusPill status={p.status === 'available' ? 'available' : p.status === 'applied' ? 'applied' : 'idle'} tone={p.status === 'available' ? 'amber' : p.status === 'applied' ? 'green' : 'slate'} />
                </div>
                <div className="patch-arrow">
                  <span className="mono muted">fixed build</span>
                  <b className="mono c-green">{p.fixedVersion}</b>
                </div>
                <div className="chip-line">
                  {p.cves.map((c: string) => <span className="code-chip" key={c}>{c}</span>)}
                  {p.rebootRequired && <span className="warn-chip">reboot required</span>}
                  {p.restartService && <span className="soft-chip">restart {p.restartService}</span>}
                  <span className="soft-chip">{p.sizeMb} MB</span>
                </div>
                {p.supersedes && (
                  <div className="patch-line"><span className="k">Supersedes</span> <span className="mono">{p.supersedes}</span></div>
                )}
                {p.notes && <div className="patch-notes">{p.notes}</div>}
                <div className="patch-foot">
                  <span><b>{p.openFindings}</b> open · {p.findingIds.length} linked finding(s)</span>
                  <span className="muted small mono clamp1">{p.assets.slice(0, 3).join(', ')}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <div className="cols-12">
        <Card className="span-7" title="No vendor patch available" subtitle="Autonomous decision: apply compensating controls (virtual patch / exposure reduction)" icon={<CircleAlert size={16} />}>
          {unavailable.length === 0 ? (
            <Empty text="Every open finding has a compatible vendor patch." />
          ) : (
            <div className="tbl-wrap">
              <table className="tbl">
                <thead><tr><th>Finding</th><th>CVE</th><th>Asset</th><th>Package</th><th>Status</th></tr></thead>
                <tbody>
                  {unavailable.map((u: any) => (
                    <tr key={u.id}>
                      <td className="mono">{u.id}</td>
                      <td className="mono">{u.cve}</td>
                      <td>{u.hostname}</td>
                      <td className="mono small">{u.package}</td>
                      <td><StatusPill status={u.status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div className="alt-box">
                <b>Compensating controls applied per policy:</b> virtual patch / WAF rule, network restriction, least-privilege hardening and threat monitoring watchlist. See each finding's dossier for the exact alternative remediation.
              </div>
            </div>
          )}
        </Card>

        <Card className="span-5" title="Supersedence & prerequisite notes" subtitle="Older fixed builds replaced by a single newer build" icon={<RefreshCw size={16} />}>
          {superseded.length === 0 ? (
            <Empty text="No superseded entries." />
          ) : (
            <div className="supersede-list">
              {superseded.map((s: any, i: number) => (
                <div className="supersede-row" key={i}>
                  <div>
                    <div className="mono">{s.package} → <span className="c-green">{s.fixedVersion}</span></div>
                    <div className="muted small">supersedes {s.supersedes}</div>
                  </div>
                  <div className="chip-line">{s.cves.map((c: string) => <span className="code-chip" key={c}>{c}</span>)}</div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
