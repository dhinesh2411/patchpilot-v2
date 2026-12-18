import { useEffect, useState } from 'react';
import { Lock, Play, Save, ShieldCheck, Sliders, Undo2, UserCheck } from 'lucide-react';
import { postJson, putJson, useApi } from '../api';
import { Card, Empty, ErrorBox, Loader, StatusPill, Toggle, cx } from '../ui';

function PolicyCard({ policy, envCount, hitlOn, onChanged, notify }: { policy: any; envCount: number; hitlOn: boolean; onChanged: (msg?: string) => void; notify: (msg: string, kind?: 'ok' | 'err') => void }) {
  const [form, setForm] = useState<any>(policy);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setForm(policy);
  }, [policy.updated_at]);
  const update = (k: string, v: any) => setForm((f: any) => ({ ...f, [k]: v }));
  const dirty = ['min_risk_autonomous', 'require_approval_above_risk', 'require_approval_on_reboot', 'reboot_allowed', 'canary_enabled', 'max_concurrent', 'max_parallel_agents', 'enforce_window', 'window_start', 'window_end', 'retry_limit', 'auto_rollback', 'allow_mitigation', 'active', 'name', 'description']
    .some((k) => form[k] !== policy[k]);

  const save = async () => {
    setBusy(true);
    try {
      const payload: any = { actor: 'console-admin' };
      for (const k of ['name', 'description', 'environment', 'min_risk_autonomous', 'require_approval_above_risk', 'require_approval_on_reboot', 'reboot_allowed', 'canary_enabled', 'max_concurrent', 'max_parallel_agents', 'enforce_window', 'window_start', 'window_end', 'retry_limit', 'auto_rollback', 'allow_mitigation', 'active']) {
        payload[k] = form[k];
      }
      const res = await putJson(`/api/policies/${policy.id}`, payload);
      const n = Object.keys(res.changed || {}).length;
      notify(n ? `${policy.name} saved — ${n} field(s) updated` : 'No changes to save', 'ok');
      onChanged();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={cx('policy-card', !form.active && 'policy-off')}>
      <div className="policy-head">
        <div>
          <div className="policy-name">{form.name}</div>
          <div className="muted small">{form.description}</div>
          <div className="chip-line" style={{ marginTop: 8 }}>
            <span className="soft-chip mono">{policy.id}</span>
            <span className={cx('soft-chip', 'cap')}>env: {form.environment === '*' ? 'any' : form.environment} · {envCount} asset(s)</span>
            <StatusPill status={form.active ? 'active' : 'inactive'} tone={form.active ? 'green' : 'slate'} />
          </div>
        </div>
        <div className="policy-head-right">
          <Toggle checked={!!form.active} onChange={(v) => update('active', v ? 1 : 0)} label={form.active ? 'Active' : 'Inactive'} />
        </div>
      </div>

      <div className="policy-grid">
        <div className={cx('field', !hitlOn && 'hitl-dim')}>
          <label>Autonomy threshold · risk ≥ <b>{form.min_risk_autonomous}</b> <span className="hitl-chip">HITL mode</span></label>
          <input type="range" min={0} max={100} step={1} value={form.min_risk_autonomous} onChange={(e) => update('min_risk_autonomous', Number(e.target.value))} />
          <span className="hint">{hitlOn ? 'Below this risk the finding is deferred to review.' : 'Ignored while zero-HITL is active — every compatible finding is pre-authorised.'}</span>
        </div>
        <div className={cx('field', !hitlOn && 'hitl-dim')}>
          <label>Approval ceiling · risk ≥ <b>{form.require_approval_above_risk}</b> <span className="hitl-chip">HITL mode</span></label>
          <input type="range" min={50} max={100} step={1} value={form.require_approval_above_risk} onChange={(e) => update('require_approval_above_risk', Number(e.target.value))} />
          <span className="hint">{hitlOn ? 'At or above this risk, a human must approve before execution.' : 'Ignored while zero-HITL is active — no human approvals exist.'}</span>
        </div>
        <div className="field compact">
          <label>Max concurrent patches</label>
          <input className="num" type="number" min={1} max={16} value={form.max_concurrent} onChange={(e) => update('max_concurrent', Number(e.target.value))} />
        </div>
        <div className="field compact">
          <label>Max parallel agents</label>
          <input className="num" type="number" min={1} max={32} value={form.max_parallel_agents} onChange={(e) => update('max_parallel_agents', Number(e.target.value))} />
        </div>
        <div className="field compact">
          <label>Retry limit (transient failures)</label>
          <input className="num" type="number" min={0} max={5} value={form.retry_limit} onChange={(e) => update('retry_limit', Number(e.target.value))} />
        </div>
        <div className="field compact">
          <label>Maintenance window (UTC)</label>
          <div className="window-inputs">
            <input className="mono" value={form.window_start} onChange={(e) => update('window_start', e.target.value)} placeholder="00:00" />
            <span>–</span>
            <input className="mono" value={form.window_end} onChange={(e) => update('window_end', e.target.value)} placeholder="06:00" />
          </div>
          <Toggle checked={!!form.enforce_window} onChange={(v) => update('enforce_window', v ? 1 : 0)} label="Enforce window" />
        </div>
      </div>

      <div className="policy-switches">
        <Toggle checked={!!form.reboot_allowed} onChange={(v) => update('reboot_allowed', v ? 1 : 0)} label="Reboot allowed" />
        <span className={cx(!hitlOn && 'hitl-dim-inline')}>
          <Toggle checked={!!form.require_approval_on_reboot} onChange={(v) => update('require_approval_on_reboot', v ? 1 : 0)} label="Approval required for reboot (HITL mode)" />
        </span>
        <Toggle checked={!!form.auto_rollback} onChange={(v) => update('auto_rollback', v ? 1 : 0)} label="Automatic rollback on failed verification" />
        <Toggle checked={!!form.allow_mitigation} onChange={(v) => update('allow_mitigation', v ? 1 : 0)} label="Allow compensating mitigation when no patch exists" />
        <Toggle checked={!!form.canary_enabled} onChange={(v) => update('canary_enabled', v ? 1 : 0)} label="Canary first job" />
      </div>

      <div className="policy-foot">
        <span className="muted small">Last updated {form.updated_at ? new Date(form.updated_at).toLocaleString() : '—'}</span>
        <div className="row gap8">
          <button className="btn ghost sm" disabled={!dirty || busy} onClick={() => setForm(policy)}><Undo2 size={13} /> Reset</button>
          <button className="btn primary sm" disabled={!dirty || busy} onClick={save}><Save size={13} /> {busy ? 'Saving…' : 'Save policy'}</button>
        </div>
      </div>
    </div>
  );
}

export default function Policies({ tick, onChanged, notify }: { tick: number; onChanged: (msg?: string) => void; notify: (msg: string, kind?: 'ok' | 'err') => void }) {
  const { data, error } = useApi<any>('/api/policies', tick);
  const [gateBusy, setGateBusy] = useState(false);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loader label="Loading policy set…" />;
  const hitlOn = !!data.hitlEnabled;

  const toggleGate = async (next: boolean) => {
    setGateBusy(true);
    try {
      const res = await postJson('/api/settings', { hitlEnabled: next, actor: 'console-admin' });
      if (!next) {
        const released = res.released?.length || 0;
        notify(released
          ? `Human approval gate disabled — zero-HITL active. ${released} pending approval(s) auto-released and dispatched.`
          : 'Human approval gate disabled — zero-HITL active: fully automatic, no human approvals.');
      } else {
        notify('Human approval gate enabled — risk ceiling & reboot guards will route to Approvals.');
      }
      onChanged();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    } finally {
      setGateBusy(false);
    }
  };

  const hitlSteps: string[][] = [
    ['1', 'No patch available', 'Policy allows mitigation → compensating controls; otherwise defer.'],
    ['2', 'Risk below threshold', 'Defer — finding stays in queue and is re-evaluated on the next run.'],
    ['3', 'Reboot rules', 'Reboot not allowed → approval; reboot guard active → approval.'],
    ['4', 'Risk ≥ ceiling', 'Needs human approval — surfaced in the Approvals tab; never auto-executed.'],
    ['5', 'Window enforced', 'Outside window → defer to the next maintenance window.'],
    ['6', 'Authorised', 'Snapshot → precheck → patch → verify → rollback on failure → close loop.'],
  ];
  const zeroHitlSteps: string[][] = [
    ['1', 'No patch available', 'Policy allows mitigation → compensating controls applied automatically; otherwise defer.'],
    ['2', 'Reboot not allowed', 'Hard boundary: reboot-requiring patches defer instead of escalating (no human to ask).'],
    ['3', 'Window enforced', 'Outside the maintenance window → defer; runs automatically inside the window.'],
    ['4', 'Fully automatic', 'Zero-HITL: snapshot → precheck → patch → verify → rollback on failure → close loop. No approval is ever requested.'],
  ];
  const steps = hitlOn ? hitlSteps : zeroHitlSteps;

  return (
    <div className="stack">
      <div className={cx('notice', hitlOn ? 'gate' : 'zero')}>
        <div className="notice-icon">{hitlOn ? <UserCheck size={16} /> : <ShieldCheck size={16} />}</div>
        <div className="notice-grow">
          <b>Human approval gate (HITL) is {hitlOn ? 'ON' : 'OFF — zero-HITL, fully automatic'}.</b>
          <div className="muted small">
            {hitlOn
              ? 'Policy ceilings, reboot guards and the autonomy threshold route high-impact changes to the Approvals tab. Turn the gate off to remove human approvals entirely: pending approvals are auto-released and every compatible finding executes automatically.'
              : 'No human approvals are requested. Every finding with a compatible patch is pre-authorised by the policy engine and patched end-to-end automatically. The autonomy threshold, approval ceiling and reboot-approval guard below apply only while the gate is ON; hard boundaries still defer (reboot not allowed, mitigation disabled, enforced maintenance window, no matching policy).'}
          </div>
          <div className="muted small">
            Config: <span className="mono">PATCHPILOT_HITL=1</span> enables the gate at seed/reset (default <span className="mono">0</span> = zero-HITL) · runtime switch: <span className="mono">POST /api/settings {'{'} "hitlEnabled": true {'}'}</span>
          </div>
        </div>
        <div className="notice-side">
          <Toggle checked={hitlOn} onChange={toggleGate} label={hitlOn ? 'Gate ON' : 'Zero-HITL'} disabled={gateBusy} />
        </div>
      </div>

      <div className="notice">
        <div className="notice-icon"><Lock size={16} /></div>
        <div>
          <b>Deterministic policy boundary — no model decides authorisation.</b>
          <div className="muted small">
            Environment-matched policies set reboot permission, maintenance window, concurrency caps, retry limits, rollback and mitigation behaviour. Decisions are recomputed and re-validated immediately before execution, and every change is written to the hash-chained audit log.
          </div>
        </div>
      </div>

      <div className="policy-list">
        {data.items.map((p: any) => (
          <PolicyCard key={p.id} policy={p} hitlOn={hitlOn} envCount={p.environment === '*' ? Object.values(data.environmentAssets || {}).reduce((a: any, b: any) => a + Number(b), 0) : (data.environmentAssets?.[p.environment] || 0)} onChanged={onChanged} notify={notify} />
        ))}
      </div>

      <Card title={hitlOn ? 'Decision flow (human approval gate ON)' : 'Decision flow (zero-HITL — fully automatic)'} icon={<ShieldCheck size={16} />}>
        <div className="decision-flow">
          {steps.map(([n, t, d]) => (
            <div className="flow-step" key={n}>
              <span className="flow-n">{n}</span>
              <div><b>{t}</b><div className="muted small">{d}</div></div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
