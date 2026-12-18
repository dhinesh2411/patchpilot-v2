import { AlertTriangle, ArrowRight, BrainCircuit, CheckCircle2, Clock3, Flame, ListOrdered, Play, Radio, ShieldAlert, ShieldCheck, Timer, TrendingDown, UserCheck } from 'lucide-react';
import { useApi } from '../api';
import { Card, Donut, Empty, ErrorBox, HBars, Kpi, Loader, Meter, PriorityBadge, StatusPill, actionTone, eventBrief, fmtMs, fmtPct, fmtTime, riskTone, cx } from '../ui';

type Props = {
  tick: number;
  liveEvents: any[];
  onOpenFinding: (id: string) => void;
  goTab: (tab: string) => void;
  onRun: () => void;
  busy: boolean;
};

export default function Overview({ tick, liveEvents, onOpenFinding, goTab, onRun, busy }: Props) {
  const { data: ov, error } = useApi<any>('/api/overview', tick);
  if (error) return <ErrorBox error={error} />;
  if (!ov) return <Loader label="Loading risk posture…" />;

  const f = ov.findings;
  const r = ov.risk;
  const rem = ov.remediation;
  const lastRun = ov.run?.lastRun;
  const hitl = !!ov.run?.hitlEnabled;
  const sla = f.slaBreached + f.slaDueSoon + f.slaOk || 1;

  return (
    <div className="stack">
      <div className="kpi-grid">
        <Kpi label="Open findings" value={f.open} tone="amber" icon={<ShieldAlert size={16} />} sub={<span><b className="c-red">{f.priorityOpen.P0}</b> P0 · <b className="c-orange">{f.priorityOpen.P1}</b> P1 · {f.awaitingApproval} gated</span>}>
          <Meter value={f.open} max={Math.max(1, f.total)} tone="amber" />
        </Kpi>
        <Kpi label="Verified remediated" value={f.verified} tone="green" icon={<ShieldCheck size={16} />} sub={<span>{f.mitigated} mitigated · {fmtPct(r.compliancePct)} compliance</span>}>
          <Meter value={f.verified} max={Math.max(1, f.total)} tone="green" />
        </Kpi>
        <Kpi label="Awaiting approval" value={hitl ? f.awaitingApproval : 0} tone={hitl && f.awaitingApproval > 0 ? 'red' : 'green'} icon={<UserCheck size={16} />} sub={hitl ? 'policy-gated, high-impact changes' : 'zero-HITL active — no human approvals required'}>
          <button className="kpi-link" onClick={() => goTab(hitl ? 'approvals' : 'policies')}>{hitl ? 'Review approvals' : 'Gate settings'} <ArrowRight size={12} /></button>
        </Kpi>
        <Kpi label="CISA KEV open" value={f.kevOpen} tone="red" icon={<Flame size={16} />} sub={`${f.kev} KEV-linked findings tracked`} />
        <Kpi label="Mean time to remediate" value={rem.mttrHours == null ? '—' : `${rem.mttrHours}h`} tone="sky" icon={<Timer size={16} />} sub="closed findings · detected → verified" />
        <Kpi label="Risk reduced" value={fmtPct(r.reductionPct)} tone="violet" icon={<TrendingDown size={16} />} sub={<span>{r.verifiedRiskReduced} of {r.totalRisk} risk pts</span>}>
          <Meter value={r.reductionPct} tone="violet" />
        </Kpi>
      </div>

      <div className="cols-12">
        <Card className="span-5" title="Open findings by priority" subtitle="Dynamic risk ranking — P0 requires immediate action" icon={<ListOrdered size={16} />}>
          <HBars
            max={Math.max(1, f.priorityOpen.P0, f.priorityOpen.P1, f.priorityOpen.P2, f.priorityOpen.P3)}
            rows={[
              { label: <span><PriorityBadge priority="P0" /> Critical</span>, value: f.priorityOpen.P0, color: 'var(--red)' },
              { label: <span><PriorityBadge priority="P1" /> High</span>, value: f.priorityOpen.P1, color: 'var(--orange)' },
              { label: <span><PriorityBadge priority="P2" /> Medium</span>, value: f.priorityOpen.P2, color: 'var(--amber)' },
              { label: <span><PriorityBadge priority="P3" /> Low</span>, value: f.priorityOpen.P3, color: 'var(--sky)' },
            ]}
          />
          <div className="mini-note">
            <BrainCircuit size={14} /> {f.autoEscalations} finding(s) auto-escalated by threat-intel correlation (KEV / exploit / exposure).
            <button className="link" onClick={() => goTab('vulns')}>Open queue</button>
          </div>
        </Card>

        <Card className="span-3" title="Risk posture" subtitle="Residual vs retired risk" icon={<ShieldCheck size={16} />}>
          <div className="donut-wrap">
            <Donut
              segments={[
                { value: r.verifiedRiskReduced, color: 'var(--green)' },
                { value: r.openRisk, color: 'var(--amber)' },
              ]}
              center={
                <div>
                  <div className="donut-big">{fmtPct(r.reductionPct)}</div>
                  <div className="donut-sub">retired</div>
                </div>
              }
            />
            <div className="legend">
              <div className="legend-row"><i style={{ background: 'var(--green)' }} /> <span>Verified risk retired</span> <b>{r.verifiedRiskReduced}</b></div>
              <div className="legend-row"><i style={{ background: 'var(--amber)' }} /> <span>Open residual risk</span> <b>{r.openRisk}</b></div>
              <div className="legend-row"><i style={{ background: 'rgba(255,255,255,.12)' }} /> <span>Total tracked risk</span> <b>{r.totalRisk}</b></div>
            </div>
          </div>
        </Card>

        <Card className="span-4" title="SLA compliance" subtitle="Open findings against policy SLA clocks" icon={<Clock3 size={16} />}>
          <div className="sla-bar">
            <span style={{ width: `${(f.slaBreached / sla) * 100}%`, background: 'var(--red)' }} />
            <span style={{ width: `${(f.slaDueSoon / sla) * 100}%`, background: 'var(--amber)' }} />
            <span style={{ width: `${(f.slaOk / sla) * 100}%`, background: 'var(--green)' }} />
          </div>
          <div className="sla-rows">
            <div><i style={{ background: 'var(--red)' }} /> Breached <b>{f.slaBreached}</b></div>
            <div><i style={{ background: 'var(--amber)' }} /> Due within 24h <b>{f.slaDueSoon}</b></div>
            <div><i style={{ background: 'var(--green)' }} /> On track <b>{f.slaOk}</b></div>
          </div>
          <p className="muted small">KEV findings carry a 3-day SLA; internet-facing criticals 5 days. SLA breaches are auto-escalated to P0/P1 where risk warrants.</p>
        </Card>
      </div>

      <div className="cols-12">
        <Card
          className="span-7"
          title="Latest autonomous run"
          subtitle={lastRun ? `${lastRun.kind} run · ${lastRun.id}` : 'No orchestration run yet'}
          icon={<Play size={16} />}
          action={
            <button className="btn ghost sm" onClick={() => (lastRun ? goTab('agents') : onRun())} disabled={busy}>
              {lastRun ? <>Open agent run <ArrowRight size={13} /></> : <>Run autonomous remediation</>}
            </button>
          }
        >
          {lastRun ? (
            <>
              <div className="run-strip">
                <div><span className="k">Kind</span><b className="cap">{lastRun.kind}</b></div>
                <div><span className="k">Status</span><StatusPill status={lastRun.status} /></div>
                <div><span className="k">Findings</span><b>{lastRun.findings_processed}/{lastRun.findings_total}</b></div>
                <div><span className="k">Duration</span><b>{fmtMs(lastRun.summary?.duration_ms)}</b></div>
                <div><span className="k">Started</span><b>{fmtTime(lastRun.started_at)}</b></div>
              </div>
              <div className="run-outcomes">
                {([
                  ['verified', 'verified', 'green'],
                  ['mitigated', 'mitigated', 'teal'],
                  ['awaiting_approval', 'awaiting approval', 'amber'],
                  ['deferred', 'deferred', 'slate'],
                  ['rolled_back', 'rolled back', 'red'],
                  ['failed', 'failed', 'red'],
                ] as const).map(([k, label, tone]) => (
                  <div key={k} className={`outcome tone-${tone}-soft`}>
                    <span className="outcome-n">{lastRun[k] ?? 0}</span>
                    <span className="outcome-l">{label}</span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <Empty text="No run recorded yet. Start the autonomous remediation across all queued findings." icon={<Play size={18} />} />
          )}
        </Card>

        <Card className="span-5" title="Top risks" subtitle="Highest-priority open findings" icon={<AlertTriangle size={16} />}>
          {f.topRisks.length === 0 ? (
            <Empty text="No open findings." />
          ) : (
            <div className="risk-list">
              {f.topRisks.map((t: any) => (
                <button className="risk-row" key={t.id} onClick={() => onOpenFinding(t.id)}>
                  <PriorityBadge priority={t.priority} />
                  <div className="risk-main">
                    <div className="mono">{t.cve}</div>
                    <div className="muted small">{t.package} · {t.hostname}</div>
                  </div>
                  <div className="risk-score" style={{ color: `var(--${riskTone(t.riskScore)})` }}>{Number(t.riskScore).toFixed(1)}</div>
                </button>
              ))}
            </div>
          )}
        </Card>
      </div>

      <div className="cols-12">
        <Card className="span-6" title="KEV exposure" subtitle="CISA Known Exploited Vulnerabilities with open detections" icon={<Flame size={16} />}>
          {f.kevList.length === 0 ? (
            <Empty text="No open KEV-linked findings." icon={<CheckCircle2 size={18} />} />
          ) : (
            <div className="risk-list">
              {f.kevList.map((k: any) => (
                <button className="risk-row" key={k.id} onClick={() => onOpenFinding(k.id)}>
                  <PriorityBadge priority={k.priority} />
                  <div className="risk-main">
                    <div className="mono">{k.cve}</div>
                    <div className="muted small">{k.hostname}</div>
                  </div>
                  <div className="risk-score" style={{ color: `var(--${riskTone(k.riskScore)})` }}>{Number(k.riskScore).toFixed(1)}</div>
                </button>
              ))}
            </div>
          )}
        </Card>

        <Card
          className="span-6"
          title="Live activity"
          subtitle="Streaming audit events (SSE)"
          icon={<Radio size={16} />}
          action={<button className="link" onClick={() => goTab('audit')}>Audit trail <ArrowRight size={12} /></button>}
        >
          {liveEvents.length === 0 ? (
            <Empty text="Waiting for events… trigger a run, advance a finding or ingest a scan." />
          ) : (
            <div className="ticker">
              {liveEvents.slice(0, 8).map((e: any) => (
                <div className="tick-row" key={e.id}>
                  <span className={`tick-dot tbg-${actionTone(e.action)}`} />
                  <span className="tick-ts mono">{fmtTime(e.ts)}</span>
                  <span className="tick-action mono">{e.action}</span>
                  <span className="tick-actor">{e.actor}</span>
                  <span className="tick-brief">{eventBrief(e)}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
