import { useState } from 'react';
import { Check, ShieldAlert, ShieldCheck, UserCheck, X } from 'lucide-react';
import { postJson, useApi } from '../api';
import { Card, Empty, ErrorBox, Loader, PriorityBadge, StatusPill, cx, fmtDateTime, riskTone } from '../ui';

export default function Approvals({ tick, onChanged, notify }: { tick: number; onChanged: (msg?: string) => void; notify: (msg: string, kind?: 'ok' | 'err') => void }) {
  const { data, error } = useApi<any>('/api/approvals', tick);
  const [busy, setBusy] = useState<string | null>(null);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loader label="Loading approvals…" />;
  const hitlOn = !!data.hitlEnabled;
  const pending = data.items.filter((a: any) => a.status === 'pending');
  const history = data.items.filter((a: any) => a.status !== 'pending');

  const enableGate = async () => {
    setBusy('gate');
    try {
      await postJson('/api/settings', { hitlEnabled: true, actor: 'console-analyst' });
      notify('Human approval gate enabled — risk ceiling & reboot guards now route to Approvals', 'ok');
      onChanged();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    } finally {
      setBusy(null);
    }
  };

  const decide = async (id: string, approve: boolean, finding: string) => {
    setBusy(id);
    try {
      await postJson(`/api/approvals/${id}/${approve ? 'approve' : 'reject'}`, { actor: 'console-analyst' });
      notify(approve ? `Approved ${finding} — remediation dispatched` : `Rejected ${finding} — deferred for review`, 'ok');
      onChanged();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="stack">
      {!hitlOn && (
        <div className="notice zero">
          <div className="notice-icon"><ShieldCheck size={16} /></div>
          <div className="notice-grow">
            <b>Human approval gate is OFF — zero-HITL (fully automatic).</b>
            <div className="muted small">
              No approvals are requested: every compatible finding is pre-authorised by the policy engine, executed, verified and closed without human interaction.
              Re-enable the gate any time (here, in the header, or with <span className="mono">PATCHPILOT_HITL=1</span>); disabling it again auto-releases any pending approval.
            </div>
          </div>
          <button className="btn ghost sm" disabled={busy === 'gate'} onClick={enableGate}><UserCheck size={13} /> Enable human approvals</button>
        </div>
      )}
      <div className="kpi-grid compact four">
        <div className={cx('kpi', hitlOn ? 'kpi-amber' : 'kpi-green')}>
          <div className="kpi-top"><span className="kpi-label">Pending approvals</span><span className="kpi-icon">{hitlOn ? <ShieldAlert size={16} /> : <ShieldCheck size={16} />}</span></div>
          <div className="kpi-value">{data.pending}</div>
          <div className="kpi-sub">{hitlOn ? 'zero-HITL applies below policy ceilings' : 'zero-HITL active — nothing waits for a human'}</div>
        </div>
        <div className="kpi kpi-green">
          <div className="kpi-top"><span className="kpi-label">Approved</span><span className="kpi-icon"><Check size={16} /></span></div>
          <div className="kpi-value">{history.filter((h: any) => h.status === 'approved').length}</div>
          <div className="kpi-sub">human-approved, then auto-executed</div>
        </div>
        <div className="kpi kpi-red">
          <div className="kpi-top"><span className="kpi-label">Rejected</span><span className="kpi-icon"><X size={16} /></span></div>
          <div className="kpi-value">{history.filter((h: any) => h.status === 'rejected').length}</div>
          <div className="kpi-sub">deferred, no action taken</div>
        </div>
        <div className="kpi kpi-sky">
          <div className="kpi-top"><span className="kpi-label">Total requests</span></div>
          <div className="kpi-value">{data.items.length}</div>
          <div className="kpi-sub">approval gate is fail-closed</div>
        </div>
      </div>

      <Card title={hitlOn ? 'Awaiting human decision' : 'Nothing to approve — zero-HITL'} subtitle={hitlOn ? 'Policy-gated high-impact changes: risk above ceiling or reboot-guard policies' : 'Approval requests only appear when the human approval gate is enabled'} icon={<ShieldAlert size={16} />}>
        {pending.length === 0 ? (
          <Empty text={hitlOn ? 'Nothing waiting for approval. Autonomous decisions stay inside the active policy boundary.' : 'Human approval gate is disabled. Every finding with a compatible patch executes automatically under policy; no approvals are created.'} />
        ) : (
          <div className="approval-grid">
            {pending.map((a: any) => (
              <div className="approval-card" key={a.id}>
                <div className="approval-top">
                  <PriorityBadge priority={a.priority} />
                  <div className="approval-title">
                    <div className="mono">{a.cve} <span className="muted">· {a.package}</span></div>
                    <div className="muted small">{a.hostname} · {a.environment} · requested {fmtDateTime(a.created_at)}</div>
                  </div>
                  <div className="risk-score lg" style={{ color: `var(--${riskTone(a.current_risk)})` }}>{Number(a.current_risk).toFixed(1)}</div>
                </div>
                <div className="approval-reason">
                  <span className="k">Policy</span> <span className="mono">{a.requested_by}</span>
                  <div className="muted small">Reason: {a.reason || 'approval required by policy'}</div>
                </div>
                <div className="approval-actions">
                  <button className="btn danger" disabled={busy === a.id} onClick={() => decide(a.id, false, a.finding_id)}><X size={14} /> Reject</button>
                  <button className="btn primary" disabled={busy === a.id} onClick={() => decide(a.id, true, a.finding_id)}><Check size={14} /> Approve &amp; dispatch</button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card pad={false} title="Decision history" subtitle="Every approval decision is written to the hash-chained audit trail" icon={<Check size={16} />}>
        {history.length === 0 ? (
          <Empty text="No past approval decisions yet." />
        ) : (
          <div className="tbl-wrap">
            <table className="tbl">
              <thead><tr><th>Finding</th><th>CVE</th><th>Asset</th><th>Risk</th><th>Policy</th><th>Decision</th><th>Decided by</th><th>At</th></tr></thead>
              <tbody>
                {history.map((a: any) => (
                  <tr key={a.id}>
                    <td className="mono">{a.finding_id}</td>
                    <td className="mono">{a.cve}</td>
                    <td>{a.hostname}</td>
                    <td>{Number(a.risk_score).toFixed(1)}</td>
                    <td className="mono small">{a.requested_by}</td>
                    <td><StatusPill status={a.status} /></td>
                    <td>{a.decided_by || '—'}</td>
                    <td className="muted small">{fmtDateTime(a.decided_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
}
