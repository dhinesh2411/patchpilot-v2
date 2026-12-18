import { useMemo, useState } from 'react';
import { ArrowUpDown, Flame, Search, SlidersHorizontal } from 'lucide-react';
import { useApi } from '../api';
import { Card, Empty, ErrorBox, Loader, Meter, PriorityBadge, StatusPill, cx, fmtAgo, riskTone } from '../ui';

const STATUS_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'open', label: 'Open' },
  { id: 'awaiting_approval', label: 'Awaiting approval' },
  { id: 'deferred', label: 'Deferred' },
  { id: 'verified', label: 'Verified' },
  { id: 'mitigated', label: 'Mitigated' },
  { id: 'rolled_back', label: 'Rolled back' },
  { id: 'failed', label: 'Failed' },
];

export default function Vulnerabilities({ tick, onOpenFinding }: { tick: number; onOpenFinding: (id: string) => void }) {
  const { data, error } = useApi<any>('/api/findings?limit=1000&sort=priority', tick);
  const [status, setStatus] = useState('all');
  const [priority, setPriority] = useState('all');
  const [q, setQ] = useState('');
  const [sort, setSort] = useState<'priority' | 'risk' | 'sla' | 'cve'>('priority');

  const items: any[] = data?.items || [];
  const counts = useMemo(() => {
    const c: Record<string, number> = { all: items.length };
    items.forEach((i) => {
      c[i.status] = (c[i.status] || 0) + 1;
    });
    return c;
  }, [items]);
  const openSet = ['open', 'remediating', 'awaiting_approval', 'deferred'].reduce((a, k) => a + (counts[k] || 0), 0);

  const filtered = useMemo(() => {
    let rows = items.filter((f) => {
      if (status !== 'all') {
        if (status === 'open') {
          if (!['open', 'remediating', 'awaiting_approval', 'deferred'].includes(f.status)) return false;
        } else if (f.status !== status) return false;
      }
      if (priority !== 'all' && f.priority !== priority) return false;
      if (q) {
        const hay = `${f.id} ${f.cve} ${f.title || ''} ${f.hostname} ${f.package} ${f.businessUnit || ''} ${f.threatActor || ''}`.toLowerCase();
        if (!hay.includes(q.toLowerCase())) return false;
      }
      return true;
    });
    const order: Record<string, number> = { P0: 0, P1: 1, P2: 2, P3: 3 };
    if (sort === 'risk') rows = [...rows].sort((a, b) => b.riskScore - a.riskScore);
    else if (sort === 'sla') rows = [...rows].sort((a, b) => (a.slaDue || '').localeCompare(b.slaDue || ''));
    else if (sort === 'cve') rows = [...rows].sort((a, b) => a.cve.localeCompare(b.cve));
    else rows = [...rows].sort((a, b) => order[a.priority] - order[b.priority] || b.riskScore - a.riskScore);
    return rows;
  }, [items, status, priority, q, sort]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loader label="Loading vulnerability queue…" />;

  return (
    <div className="stack">
      <div className="kpi-grid compact">
        {(['P0', 'P1', 'P2', 'P3'] as const).map((p) => {
          const openCount = items.filter((i) => i.priority === p && ['open', 'awaiting_approval', 'remediating', 'deferred'].includes(i.status)).length;
          const total = items.filter((i) => i.priority === p).length;
          return (
            <button key={p} className={cx('prio-tile', `prio-tile-${p.toLowerCase()}`, priority === p && 'active')} onClick={() => setPriority(priority === p ? 'all' : p)}>
              <div className="prio-tile-top"><PriorityBadge priority={p} /> <span>{total} total</span></div>
              <div className="prio-tile-n">{openCount}</div>
              <div className="prio-tile-l">open now</div>
            </button>
          );
        })}
        <div className="prio-tile ghost">
          <div className="prio-tile-top"><span className="k">Total findings</span></div>
          <div className="prio-tile-n">{items.length}</div>
          <div className="prio-tile-l">{openSet} open set</div>
        </div>
      </div>

      <Card pad={false} title="Vulnerability queue" subtitle="Click any finding to open the full remediation dossier" icon={<SlidersHorizontal size={16} />}
        action={
          <div className="toolbar">
            <div className="search">
              <Search size={14} />
              <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search CVE, host, package, BU…" />
            </div>
            <div className="select-wrap">
              <ArrowUpDown size={13} />
              <select value={sort} onChange={(e) => setSort(e.target.value as any)}>
                <option value="priority">Sort: priority</option>
                <option value="risk">Sort: risk score</option>
                <option value="sla">Sort: SLA due</option>
                <option value="cve">Sort: CVE id</option>
              </select>
            </div>
          </div>
        }
      >
        <div className="chips-row">
          {STATUS_FILTERS.map((s) => {
            const n = s.id === 'all' ? items.length : s.id === 'open' ? ['open', 'remediating', 'awaiting_approval', 'deferred'].reduce((a, k) => a + (counts[k] || 0), 0) : counts[s.id] || 0;
            // keep chips visible even when zero, except the rarer closed states
            if (!n && s.id !== 'all') return null;
            return (
              <button key={s.id} className={cx('chip', status === s.id && 'chip-active')} onClick={() => setStatus(s.id)}>
                {s.label} <span className="chip-n">{n}</span>
              </button>
            );
          })}
          {priority !== 'all' && (
            <button className="chip chip-clear" onClick={() => setPriority('all')}>Priority {priority} ✕</button>
          )}
        </div>

        {filtered.length === 0 ? (
          <Empty text="No findings match the current filters." />
        ) : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead>
                <tr>
                  <th style={{ width: 62 }}>Prio</th>
                  <th>Vulnerability</th>
                  <th>Asset</th>
                  <th>Package</th>
                  <th style={{ width: 150 }}>Risk</th>
                  <th style={{ width: 120 }}>SLA</th>
                  <th style={{ width: 160 }}>Status</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((f) => (
                  <tr key={f.id} className="row-click" onClick={() => onOpenFinding(f.id)}>
                    <td><PriorityBadge priority={f.priority} /></td>
                    <td>
                      <div className="cell-title">
                        <span className="mono">{f.cve}</span>
                        {f.kev && <span className="kev-flag"><Flame size={11} /> KEV</span>}
                        {f.exploitAvailable && <span className="mini-flag">exploit</span>}
                      </div>
                      <div className="muted small clamp1">{f.title}</div>
                    </td>
                    <td>
                      <div className="mono">{f.hostname}</div>
                      <div className="muted small">{f.environment} · {f.criticality} · {f.exposure}</div>
                    </td>
                    <td>
                      <div className="mono small">{f.package}</div>
                      <div className="muted small mono">
                        {f.installedVersion}
                        {f.fixedVersion ? <> → <span className="c-green">{f.fixedVersion}</span></> : <span className="c-red"> · no vendor patch</span>}
                      </div>
                    </td>
                    <td>
                      <div className="risk-cell">
                        <span style={{ color: `var(--${riskTone(f.riskScore)})` }}>{Number(f.riskScore).toFixed(1)}</span>
                        <Meter value={f.riskScore} tone={riskTone(f.riskScore)} height={5} />
                      </div>
                    </td>
                    <td>
                      {['open', 'awaiting_approval', 'remediating', 'deferred'].includes(f.status) ? (
                        <span className={cx('sla', `sla-${f.slaStatus}`)}>
                          {f.slaStatus === 'breached' ? 'Breached' : f.slaStatus === 'due_soon' ? 'Due soon' : `${Math.round(f.slaHoursLeft ?? 0)}h left`}
                        </span>
                      ) : (
                        <span className="muted small">{fmtAgo(f.closedAt || f.updatedAt)}</span>
                      )}
                    </td>
                    <td><StatusPill status={f.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="tbl-foot">
          Showing <b>{filtered.length}</b> of {items.length} findings · sorted by {sort}
        </div>
      </Card>
    </div>
  );
}
