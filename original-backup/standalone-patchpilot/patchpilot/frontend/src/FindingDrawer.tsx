import { useEffect, useState } from 'react';
import {
  AlertTriangle, Check, CheckCircle2, CircleDollarSign, Clock3, Cpu, Flame, GitCommitHorizontal, KeyRound, ListChecks, MinusCircle, Play, RotateCcw, ShieldAlert, ShieldCheck, Sparkles, Terminal, UserCheck, X, XCircle,
} from 'lucide-react';
import { postJson, useApi } from './api';
import { Empty, ErrorBox, Loader, Meter, PriorityBadge, StatusPill, actionTone, cx, eventBrief, fmtDateTime, fmtMs, fmtPct, fmtTime, riskTone } from './ui';

const DECISION_LABEL: Record<string, { label: string; tone: string }> = {
  auto_remediate: { label: 'Autonomous remediation', tone: 'green' },
  needs_approval: { label: 'Awaiting approval', tone: 'amber' },
  human_approved: { label: 'Human approved', tone: 'green' },
  defer: { label: 'Deferred', tone: 'slate' },
  mitigate: { label: 'Compensating mitigation', tone: 'orange' },
  rejected_by_human: { label: 'Rejected by human', tone: 'red' },
};

function CheckRow({ c, kind }: { c: any; kind: 'compat' | 'verify' }) {
  const ok = kind === 'compat' ? c.status === 'ok' : !!c.ok;
  const warn = kind === 'compat' && c.status === 'warn';
  const skipped = kind === 'verify' && !!c.skipped;
  return (
    <div className={cx('check-row', skipped ? 'cr-skip' : ok ? 'cr-ok' : warn ? 'cr-warn' : 'cr-bad')}>
      {skipped ? <MinusCircle size={14} /> : ok ? <CheckCircle2 size={14} /> : warn ? <AlertTriangle size={14} /> : <XCircle size={14} />}
      <span className="cr-name mono">{c.name}</span>
      <span className="cr-detail">{c.detail}</span>
    </div>
  );
}

function agentSummary(a: any): string {
  const r = a.result;
  if (!r || typeof r !== 'object') return '';
  if (a.role === 'executor') return r.detail || (r.status === 'failed' ? 'transient failure' : 'upgrade applied');
  if (a.role === 'verifier') return r.detail || `${(r.checks || []).length} checks`;
  if (a.role === 'recovery') return r.failure_class || r.outcome || '';
  if (a.role === 'provisioner') return `${r.transport} · TTL ${r.ttl_seconds}s · ${r.scope}`;
  if (a.role === 'analyst') return `CVSS ${r.cvss} · EPSS ${(r.epss * 100).toFixed(0)}%${r.kev ? ' · KEV' : ''} · target ${r.target_version || 'n/a'}`;
  if (a.role === 'mitigator') return `${(r.controls || []).length} compensating controls active`;
  if (a.role === 'risk-reassessment') return `residual risk ${r.residual_risk}`;
  if (a.role === 'policy-revalidation') return `${r.decision} · authorised ${r.authorised}`;
  if (a.role === 'incident-manager') return `${r.failure_class} · fallback recorded`;
  return r.outcome || r.detail || '';
}

export default function FindingDrawer({ id, tick, onClose, onChanged, notify }: { id: string | null; tick: number; onClose: () => void; onChanged: (msg?: string) => void; notify: (msg: string, kind?: 'ok' | 'err') => void }) {
  const { data: f, error } = useApi<any>(id ? `/api/findings/${id}` : null, tick);
  const [busy, setBusy] = useState<string | null>(null);
  const [explain, setExplain] = useState<{ text: string; source?: string; model?: string } | null>(null);
  useEffect(() => {
    setExplain(null);
  }, [id]);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  if (!id) return null;

  const act = async (key: string, fn: () => Promise<any>, ok: (r: any) => string) => {
    setBusy(key);
    try {
      const res = await fn();
      notify(ok(res), res?.ok === false ? 'err' : 'ok');
      onChanged();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    } finally {
      setBusy(null);
    }
  };

  const advance = () => act('advance', () => postJson(`/api/findings/${id}/advance`, { actor: 'console-analyst' }), (r) => r.run?.prose || `Run ${r.run?.run_id || ''} complete`);
  const simRce = () => f && act('rce', () => postJson('/api/lab/rce/execute', { hostname: f.asset.hostname, cve: f.cve }), (r) => r.ok ? `Simulated RCE on ${r.hostname}: ${r.verdict}` : r.message || 'no target');
  const decide = (approve: boolean) => f?.approval && act('decide', () => postJson(`/api/approvals/${f.approval.id}/${approve ? 'approve' : 'reject'}`, { actor: 'console-analyst' }), () => approve ? `Approved ${f.id} — remediation dispatched` : `Rejected ${f.id}`);
  const explainAi = async () => {
    if (!id) return;
    setBusy('explain');
    try {
      const r = await postJson(`/api/findings/${id}/explain`, { actor: 'console-analyst' });
      setExplain({ text: r.text, source: r.source, model: r.model });
      notify(`AI explanation generated (${r.source || r.model || 'llm'}).`);
      onChanged();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="drawer-backdrop" onMouseDown={onClose}>
      <aside className="drawer" onMouseDown={(e) => e.stopPropagation()}>
        <header className="drawer-head">
          <div className="drawer-head-top">
            <span className="eyebrow">Remediation dossier · <span className="mono">{id}</span></span>
            <button className="icon-btn" onClick={onClose} aria-label="Close"><X size={18} /></button>
          </div>
          {error && !f ? (
            <ErrorBox error={error} />
          ) : !f ? (
            <Loader />
          ) : (
            <>
              <div className="drawer-title-row">
                <PriorityBadge priority={f.priority} big />
                <div className="drawer-title">
                  <div className="drawer-cve mono">{f.cve} <span className="sev-inline"><span className={`sev sev-${(f.severity || 'medium').toLowerCase()}`}>{f.severity}</span></span></div>
                  <div className="drawer-vuln-title">{f.title}</div>
                  <div className="muted small">
                    <Cpu size={12} /> {f.hostname} · {f.asset.environment} · {f.asset.criticality} criticality · {f.assetOs} · owner {f.asset.owner || 'unassigned'}
                  </div>
                </div>
                <div className="drawer-status"><StatusPill status={f.status} /></div>
              </div>
              <div className="drawer-actions">
                <button className="btn primary sm" disabled={busy !== null || f.status === 'awaiting_approval' || f.status === 'remediating'} onClick={advance}>
                  <RotateCcw size={13} /> {busy === 'advance' ? 'Running…' : f.status === 'deferred' ? 'Re-evaluate & remediate' : f.decision ? 'Re-run policy & remediate' : 'Advance finding'}
                </button>
                <button className="btn ghost sm" disabled={busy !== null} onClick={explainAi}><Sparkles size={13} /> {busy === 'explain' ? 'Thinking…' : 'Explain with AI'}</button>
                <button className="btn ghost sm" disabled={busy !== null} onClick={simRce}><Flame size={13} /> Simulate RCE attempt</button>
                {f.approval?.status === 'pending' && (
                  <>
                    <button className="btn danger sm" disabled={busy !== null} onClick={() => decide(false)}><X size={13} /> Reject</button>
                    <button className="btn primary sm" disabled={busy !== null} onClick={() => decide(true)}><Check size={13} /> Approve</button>
                  </>
                )}
              </div>
              <div className="drawer-meta-strip">
                <span><Clock3 size={12} /> detected {fmtDateTime(f.detectedAt)}</span>
                <span>SLA due {fmtDateTime(f.slaDue)}</span>
                <span className={cx(f.slaStatus === 'breached' && 'c-red', f.slaStatus === 'due_soon' && 'c-amber')}>SLA: {f.slaStatus}</span>
                {f.closedAt && <span>closed {fmtDateTime(f.closedAt)}</span>}
              </div>
            </>
          )}
        </header>

        {f && (
          <div className="drawer-body">
            {/* Risk model */}
            <section className="dsec">
              <h4><ShieldAlert size={14} /> AI-driven risk assessment <span className="muted small">· deterministic, explainable scoring</span></h4>
              <div className="risk-model">
                <div className="risk-gauge">
                  <div className="risk-big" style={{ color: `var(--${riskTone(f.risk.score)})` }}>{Number(f.risk.score).toFixed(1)}</div>
                  <div className="muted small">risk score / 100</div>
                  <PriorityBadge priority={f.priority} big />
                  <div className="muted small" style={{ marginTop: 6 }}>age {f.risk.ageDays}d · SLA {f.risk.slaDays}d window</div>
                </div>
                <div className="risk-reasons">
                  <div className="k-label">Why this rank</div>
                  <ul className="reason-list">
                    {f.risk.reasons.map((r: string, i: number) => <li key={i}>{r}</li>)}
                  </ul>
                </div>
              </div>
              <div className="breakdown">
                {f.risk.breakdown.map((b: any) => (
                  <div className="bd-row" key={b.label}>
                    <span className="bd-label">{b.label}</span>
                    <Meter value={b.value} max={b.max} tone={riskTone(f.risk.score)} height={6} />
                    <span className="bd-val mono">{b.value}/{b.max}</span>
                  </div>
                ))}
              </div>
              <div className="facts-grid">
                <div><span>CVSS</span><b>{f.vuln.cvss}</b></div>
                <div><span>EPSS</span><b>{fmtPct((f.vuln.epss || 0) * 100)}</b></div>
                <div><span>KEV</span><b className={f.vuln.kev ? 'c-red' : ''}>{f.vuln.kev ? 'Yes' : 'No'}</b></div>
                <div><span>Public exploit</span><b className={f.vuln.exploit_available ? 'c-orange' : ''}>{f.vuln.exploit_available ? 'Yes' : 'No'}</b></div>
                <div><span>Exposure</span><b className="cap">{f.exposure}</b></div>
                <div><span>Asset criticality</span><b className="cap">{f.asset.criticality}</b></div>
                <div><span>Package</span><b className="mono small">{f.package}</b></div>
                <div><span>Threat actor</span><b className="small">{f.vuln.threat_actor || '—'}</b></div>
              </div>
              {f.vuln.description && <p className="muted small desc">{f.vuln.description}</p>}
            </section>

            {/* AI agents: prioritisation & analyst narrative */}
            <section className="dsec">
              <h4><Sparkles size={14} /> AI agents — prioritisation & analyst narrative</h4>
              {(f.llmRationale || f.llmPriority) && (
                <div className="note-box"><b>LLM risk-scout ({f.llmPriority || f.priority}):</b> {f.llmRationale || '—'}</div>
              )}
              {explain?.text || f.llmNote?.note ? (
                <>
                  <div className="ai-note">{explain?.text || f.llmNote?.note}</div>
                  <div className="muted small">
                    Source: {explain?.source || f.llmNote?.source || f.llmNote?.model || 'llm'} · advisory narrative only — the deterministic policy engine remains authoritative
                    {f.llmNote?.createdAt ? ` · saved ${fmtDateTime(f.llmNote.createdAt)}` : ''}
                  </div>
                </>
              ) : (
                <div className="muted small">No AI narrative for this finding yet — click “Explain with AI”.</div>
              )}
            </section>

            {/* Patch intelligence */}
            <section className="dsec">
              <h4><GitCommitHorizontal size={14} /> Patch intelligence & compatibility</h4>
              <div className="intel-target">
                <div>
                  <div className="k-label">Target fixed version</div>
                  <div className="target-ver mono">{f.intel.targetVersion || 'No vendor patch'}</div>
                  <div className="muted small">{f.intel.packageManager} · {f.intel.kind}{f.intel.rebootRequired ? ' · reboot required' : ' · no reboot'}{f.intel.restartService ? ` · restart ${f.intel.restartService}` : ''}</div>
                </div>
                <div className="intel-flags">
                  <StatusPill status={f.intel.available ? 'available' : 'blocked'} tone={f.intel.available ? 'green' : 'red'} />
                  {f.intel.eol && <span className="warn-chip">end-of-life platform</span>}
                  {f.intel.supersedes && <span className="soft-chip">supersedes {f.intel.supersedes}</span>}
                </div>
              </div>
              <div className="checks">
                {f.intel.checks.map((c: any) => <CheckRow key={c.name} c={c} kind="compat" />)}
              </div>
              {f.intel.notes && <div className="note-box"><b>Rollout note:</b> {f.intel.notes}</div>}
              {f.intel.alternativeRemediation && (
                <div className="alt-rem"><b><ShieldCheck size={13} /> Alternative remediation / compensating controls</b><div>{f.intel.alternativeRemediation}</div></div>
              )}
              <div className="cmd-label"><Terminal size={12} /> Execution plan (simulated transport · dry-run)</div>
              <pre className="code-block">{f.intel.commandsPreview.join('\n')}</pre>
            </section>

            {/* Decision & policy */}
            <section className="dsec">
              <h4><ListChecks size={14} /> Autonomous decision & policy</h4>
              <div className="decision-line">
                {f.policy.decision && DECISION_LABEL[f.policy.decision] ? (
                  <span className={cx('decision-badge', `db-${DECISION_LABEL[f.policy.decision].tone}`)}>{DECISION_LABEL[f.policy.decision].label}</span>
                ) : (
                  <span className="decision-badge db-slate">Not yet decided</span>
                )}
                {f.policy.autonomous && <span className="chip-auto"><KeyRound size={11} /> zero-HITL autonomous</span>}
                {f.policy.matched && <span className="soft-chip">{f.policy.matched.name}</span>}
              </div>
              {f.policy.decisionReason && <div className="decision-reason">{f.policy.decisionReason}</div>}
              {f.policy.matched && (
                <div className="policy-bounds">
                  <span>autonomy ≥ <b>{f.policy.matched.min_risk_autonomous}</b></span>
                  <span>approval ≥ <b>{f.policy.matched.require_approval_above_risk}</b></span>
                  <span>window <b className="mono">{f.policy.matched.window}</b></span>
                  <span>reboot allowed <b>{String(f.policy.matched.reboot_allowed)}</b></span>
                  <span>concurrency <b>{f.policy.matched.max_concurrent}</b></span>
                  <span>retry limit <b>{f.policy.matched.retry_limit}</b></span>
                </div>
              )}
              {f.policy.hypothetical && f.status !== 'awaiting_approval' && (
                <div className="hypo-box">
                  <span className="k-label">Policy engine (live evaluation)</span>
                  <div><b className="cap">{String(f.policy.hypothetical.decision).replace('_', ' ')}</b> — {f.policy.hypothetical.rationale}</div>
                </div>
              )}
              {f.approval && (
                <div className={cx('approval-inline', f.approval.status === 'pending' && 'pending')}>
                  <div className="approval-inline-head">
                    <UserCheck size={14} /> Approval <span className="mono">{f.approval.id}</span> <StatusPill status={f.approval.status} />
                  </div>
                  <div className="muted small">Policy {f.approval.requested_by} · reason: {f.approval.reason || 'policy gate'} · requested {fmtDateTime(f.approval.created_at)}{f.approval.decided_by ? ` · decided by ${f.approval.decided_by}` : ''}</div>
                  {f.approval.status === 'pending' && (
                    <div className="row gap8" style={{ marginTop: 8 }}>
                      <button className="btn danger sm" disabled={busy !== null} onClick={() => decide(false)}><X size={13} /> Reject</button>
                      <button className="btn primary sm" disabled={busy !== null} onClick={() => decide(true)}><Check size={13} /> Approve &amp; dispatch</button>
                    </div>
                  )}
                </div>
              )}
            </section>

            {/* Execution & verification */}
            <section className="dsec">
              <h4><Play size={14} /> Execution, verification & recovery</h4>
              {f.jobs.length === 0 ? (
                <Empty text="No execution job yet — the policy decision has not authorised a change or is waiting." />
              ) : (
                f.jobs.map((j: any) => (
                  <div className="job-card" key={j.id}>
                    <div className="job-head">
                      <span className="mono">{j.id}</span>
                      <StatusPill status={j.status} />
                      {j.canary ? <span className="soft-chip">canary</span> : null}
                      <span className={cx('mode-chip', j.execution_mode === 'real' && 'mode-real')}>{j.execution_mode === 'real' ? 'REAL transport' : 'simulated'}</span>
                      <span className="muted small">attempt {j.attempt}{j.lease_id ? ` · lease ${j.lease_id}` : ''}</span>
                      <span className="job-dur mono">{fmtMs(j.duration_ms)}</span>
                    </div>
                    {j.output && (
                      <div className="job-out">
                        {j.output.detail || j.output.notes}
                        {j.output.recovered && <span className="c-green"> (recovered on retry)</span>}
                      </div>
                    )}
                    {j.postcheck?.verification && (
                      <div className="checks">
                        {j.postcheck.verification.map((c: any) => <CheckRow key={c.name} c={c} kind="verify" />)}
                      </div>
                    )}
                    {j.rollback && (
                      <div className="rollback-box"><b>Rollback executed:</b> {j.rollback.detail} <span className="muted small">restored {j.rollback.restored_version}</span></div>
                    )}
                    {j.error && <div className="job-err">{j.error}</div>}
                  </div>
                ))
              )}
            </section>

            {/* Agents */}
            <section className="dsec">
              <h4><Cpu size={14} /> Agents on this finding <span className="muted small">· {f.agents.length}</span></h4>
              {f.agents.length === 0 ? (
                <Empty text="No agents have worked this finding yet." />
              ) : (
                <div className="agent-list">
                  {f.agents.map((a: any) => (
                    <div className="agent-line" key={a.id}>
                      <span className="mono al-name">{a.name}</span>
                      <span className="soft-chip">{a.role}</span>
                      <StatusPill status={a.status} />
                      <span className="al-res muted small">{agentSummary(a)}</span>
                      <span className="mono small muted">{fmtMs(a.durationMs)}</span>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Events */}
            <section className="dsec">
              <h4><Clock3 size={14} /> Finding timeline <span className="muted small">· {f.events.length} events</span></h4>
              <div className="mini-events">
                {[...f.events].reverse().slice(0, 40).map((e: any) => (
                  <div className="mini-event" key={e.id}>
                    <span className="mono muted small">{fmtTime(e.ts)}</span>
                    <span className={cx('act', `act-${actionTone(e.action)}`)}>{e.action}</span>
                    <span className="muted small">{e.actor}</span>
                    <span className="me-brief">{eventBrief(e)}</span>
                  </div>
                ))}
              </div>
            </section>
          </div>
        )}
      </aside>
    </div>
  );
}
