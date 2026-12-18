import { useEffect, useMemo, useState } from 'react';
import { Activity, ChevronDown, ChevronRight, GitBranch, Layers, MessageSquare, Play, Users } from 'lucide-react';
import { useApi } from '../api';
import { Card, Empty, ErrorBox, Loader, ROLE_TONE, StatusPill, cx, eventBrief, fmtMs, fmtTime } from '../ui';

function resultSummary(a: any): string {
  const r = a.result;
  if (!r || typeof r !== 'object') return '';
  if (a.role === 'executor') return r.detail || (r.recovered ? 'retry succeeded' : r.status === 'failed' ? 'transient failure' : 'upgrade applied');
  if (a.role === 'verifier') return r.detail || `${(r.checks || []).length} checks`;
  if (a.role === 'recovery') return r.failure_class || r.outcome || '';
  if (a.role === 'provisioner') return `${r.transport} lease · ${r.ttl_seconds}s · ${r.scope}`;
  if (a.role === 'recruiter') return `appointed ${r.appointed} managers`;
  if (a.role === 'manager') return r.outcome ? `${r.outcome}${r.job_id ? ` · ${r.job_id}` : ''}` : '';
  if (a.role === 'risk-scout') return `${r.ranked?.length ?? 0} ranked`;
  if (a.role === 'patch-intel') return `${r.patch_available}/${r.findings} patch available`;
  if (a.role === 'threat-intel') return `${r.count} exploitation-correlated`;
  if (a.role === 'analyst') return `CVSS ${r.cvss} · EPSS ${(r.epss * 100).toFixed(0)}%${r.kev ? ' · KEV' : ''}`;
  if (a.role === 'policy-revalidation') return `${r.decision} · authorised ${r.authorised}`;
  if (a.role === 'risk-reassessment') return r.residual_risk != null ? `residual ${Number(r.residual_risk).toFixed(1)}` : '';
  if (a.role === 'mitigator') return (r.controls || []).length ? `${r.controls.length} controls active` : '';
  if (a.role === 'incident-manager') return r.failure_class || 'incident opened';
  if (a.role === 'governance') return r.active_policies ? `${r.active_policies.length} policies` : r.outcome || '';
  return r.outcome || r.status || r.detail || '';
}

function AgentNode({ a, childrenMap, depth }: { a: any; childrenMap: Record<string, any[]>; depth: number }) {
  const kids = childrenMap[a.id] || [];
  const [open, setOpen] = useState(true);
  const tone = ROLE_TONE[a.role] || 'slate';
  const summary = resultSummary(a);
  const isRunning = ['spawned', 'running'].includes(a.status);
  return (
    <div className={cx('anode', depth > 0 && 'anode-child')}>
      <div className={cx('arow', `arow-${a.status}`)} title={a.task || ''}>
        <button className="acaret" onClick={() => setOpen(!open)} disabled={!kids.length} aria-label="toggle children">
          {kids.length ? (open ? <ChevronDown size={14} /> : <ChevronRight size={14} />) : <span className="acaret-dot" />}
        </button>
        <i className={cx('astatus', `as-${a.status}`, isRunning && 'as-pulse')} />
        <span className="aname mono">{a.name}</span>
        <span className={`role role-${tone}`}>{a.role}</span>
        {kids.length > 0 && <span className="kids-n">{kids.length} child{kids.length > 1 ? 'ren' : ''}</span>}
        {summary && <span className="ares" title={summary}>{summary}</span>}
        <span className="adur mono">{isRunning ? '…' : fmtMs(a.durationMs)}</span>
        <StatusPill status={a.status} />
      </div>
      {open && kids.length > 0 && (
        <div className="akids">
          {kids.map((k) => (
            <AgentNode key={k.id} a={k} childrenMap={childrenMap} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

export default function Agents({ tick }: { tick: number }) {
  const { data: runsData, error } = useApi<any>('/api/runs?limit=30', tick);
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => {
    if (!selected && runsData?.items?.length) setSelected(runsData.items[0].id);
  }, [runsData, selected]);
  const { data } = useApi<any>(selected ? `/api/runs/${selected}` : null, tick);

  const { childrenMap, roots, stats } = useMemo(() => {
    const map: Record<string, any[]> = {};
    for (const a of data?.agents || []) {
      const key = a.parentId || 'root';
      (map[key] = map[key] || []).push(a);
    }
    const byStatus: Record<string, number> = {};
    const byRole: Record<string, number> = {};
    const byDepth: Record<number, number> = {};
    for (const a of data?.agents || []) {
      byStatus[a.status] = (byStatus[a.status] || 0) + 1;
      byRole[a.role] = (byRole[a.role] || 0) + 1;
      byDepth[a.depth] = (byDepth[a.depth] || 0) + 1;
    }
    return { childrenMap: map, roots: map['root'] || [], stats: { byStatus, byRole, byDepth } };
  }, [data]);

  if (error) return <ErrorBox error={error} />;
  if (!runsData) return <Loader label="Loading orchestration runs…" />;
  const runs = runsData.items || [];
  if (runs.length === 0) {
    return <Card><Empty text="No agent run yet. Trigger “Run full remediation” in the header — the supervisor will spawn a recruiter, finding managers and specialist workers." icon={<Users size={20} />} /></Card>;
  }
  const run = data?.run;
  const agents: any[] = data?.agents || [];
  const messages: any[] = data?.messages || [];
  const roleCount = Object.keys(stats.byRole).length;

  return (
    <div className="stack">
      <Card pad={false} className="run-head">
        <div className="run-head-row">
          <div className="run-head-main">
            <span className="eyebrow"><GitBranch size={13} /> Multi-agent orchestration</span>
            <div className="run-head-title">
              <select className="select lg mono" value={selected || ''} onChange={(e) => setSelected(e.target.value)}>
                {runs.map((r: any) => (
                  <option key={r.id} value={r.id}>
                    {r.id} · {r.kind} · {r.status} · {r.verified} verified / {r.findings_total} processed
                  </option>
                ))}
              </select>
              {run && <StatusPill status={run.status === 'finished' ? 'done' : run.status} tone={run.status === 'finished' ? 'green' : 'amber'} />}
              {run && <span className="muted small">started {fmtTime(run.started_at)} · duration {fmtMs(run.summary?.duration_ms)}</span>}
            </div>
          </div>
          <div className="run-head-metrics">
            <div><span className="k"><Users size={12} /> agents</span><b>{data?.agentCount ?? 0}</b></div>
            <div><span className="k"><Layers size={12} /> roles</span><b>{roleCount}</b></div>
            <div><span className="k"><Activity size={12} /> messages</span><b>{messages.length}</b></div>
            <div><span className="k"><Play size={12} /> findings</span><b>{run?.findings_total ?? 0}</b></div>
          </div>
        </div>
        <div className="run-head-strip">
          <span className="muted small">Hierarchy depth: </span>
          {Object.entries(stats.byDepth).sort((a, b) => Number(a[0]) - Number(b[0])).map(([d, n]) => (
            <span className="soft-chip" key={d}>level {d}: {n} agent(s)</span>
          ))}
          <span className="muted small">· status:</span>
          {Object.entries(stats.byStatus).map(([s, n]) => (
            <StatusPill key={s} status={s} tone={s === 'done' ? 'green' : s === 'waiting' ? 'amber' : s === 'failed' ? 'red' : 'sky'} />
          ))}
          {(data?.waves || []).slice(0, 4).map((w: any) => (
            <span className="soft-chip" key={w.wave}>{w.wave}: {w.scope}</span>
          ))}
        </div>
      </Card>

      <div className="cols-12">
        <Card className="span-8" title="Self-spawning agent tree" subtitle="Supervisor → recruiter → finding managers → dynamically recruited specialists (click ▸ to collapse)" icon={<Users size={16} />}>
          <div className="alegend">
            {Object.entries(ROLE_TONE).filter(([r]) => stats.byRole[r]).map(([r, tone]) => (
              <span key={r} className={`role role-${tone}`}>{r} × {stats.byRole[r]}</span>
            ))}
          </div>
          <div className="atree">
            {roots.map((a) => (
              <AgentNode key={a.id} a={a} childrenMap={childrenMap} depth={0} />
            ))}
          </div>
        </Card>

        <Card className="span-4" title="Agent-to-agent messages" subtitle="Delegation, reports and alerts exchanged during the run" icon={<MessageSquare size={16} />}>
          {messages.length === 0 ? (
            <Empty text="No messages recorded for this run." />
          ) : (
            <div className="msg-list">
              {messages.slice(-80).reverse().map((m: any) => {
                const d = m.detail || {};
                return (
                  <div className={cx('msg', `msg-${d.kind || 'report'}`)} key={m.id}>
                    <div className="msg-head">
                      <span className="msg-from mono">{d.from || m.actor}</span>
                      <span className="msg-arrow">→</span>
                      <span className="msg-to mono">{d.to || m.entityId}</span>
                      <span className={`msg-kind mk-${d.kind || 'report'}`}>{d.kind || 'report'}</span>
                    </div>
                    <div className="msg-body">{d.content || eventBrief(m)}</div>
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
