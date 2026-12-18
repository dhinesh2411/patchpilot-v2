import type { ReactNode } from 'react';

export const cx = (...xs: (string | false | null | undefined)[]) => xs.filter(Boolean).join(' ');

export function Card(props: {
  title?: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  className?: string;
  children?: ReactNode;
  pad?: boolean;
}) {
  const { title, subtitle, icon, action, className, children, pad = true } = props;
  return (
    <section className={cx('card', pad && 'pad', className)}>
      {(title || action) && (
        <header className="card-head">
          <div className="card-title-wrap">
            {icon && <span className="card-icon">{icon}</span>}
            <div>
              <div className="card-title">{title}</div>
              {subtitle && <div className="card-sub">{subtitle}</div>}
            </div>
          </div>
          {action && <div className="card-action">{action}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function PriorityBadge({ priority, big }: { priority?: string | null; big?: boolean }) {
  const p = (priority || 'P3').toUpperCase();
  return <span className={cx('prio', `prio-${p.toLowerCase()}`, big && 'prio-big')}>{p}</span>;
}

const STATUS_LABEL: Record<string, string> = {
  open: 'Open',
  awaiting_approval: 'Awaiting approval',
  remediating: 'Remediating',
  deferred: 'Deferred',
  verified: 'Verified',
  mitigated: 'Mitigated',
  rolled_back: 'Rolled back',
  failed: 'Failed',
  pending: 'Pending',
  approved: 'Approved',
  rejected: 'Rejected',
  succeeded: 'Succeeded',
  running: 'Running',
  queued: 'Queued',
  retrying: 'Retrying',
  spawned: 'Running',
  done: 'Done',
  waiting: 'Waiting',
  blocked: 'Blocked',
  breached: 'SLA breached',
  due_soon: 'Due soon',
  ok: 'On track',
  closed: 'Closed',
  available: 'Available',
  applied: 'Applied',
  idle: 'Catalogued',
  connected: 'Connected',
  disconnected: 'Disconnected',
  enabled: 'Enabled',
  disabled: 'Disabled',
  active: 'Active',
  inactive: 'Inactive',
  simulated: 'Simulated',
  available_stat: 'Available',
};

export function StatusPill({ status, tone }: { status?: string | null; tone?: string }) {
  const s = (status || '').toLowerCase();
  const cls = tone || (['verified', 'succeeded', 'done', 'approved', 'mitigated', 'ok', 'connected', 'enabled', 'active'].includes(s)
    ? 'green'
    : ['awaiting_approval', 'pending', 'waiting', 'deferred', 'due_soon', 'retrying', 'spawned', 'running', 'removing', 'remediating'].includes(s)
      ? 'amber'
      : ['failed', 'rolled_back', 'rejected', 'breached', 'disconnected', 'blocked'].includes(s)
        ? 'red'
        : ['simulated', 'available', 'queued'].includes(s)
          ? 'sky'
          : 'slate');
  const running = ['spawned', 'running', 'remediating', 'queued', 'retrying'].includes(s);
  return (
    <span className={cx('pill', `pill-${cls}`)}>
      <i className={cx('dot', running && 'dot-pulse')} />
      {STATUS_LABEL[s] || status || '—'}
    </span>
  );
}

export function SevBadge({ severity }: { severity?: string | null }) {
  const s = (severity || 'medium').toLowerCase();
  return <span className={cx('sev', `sev-${s}`)}>{s}</span>;
}

export function Meter({ value, max = 100, tone = 'amber', height = 6 }: { value: number; max?: number; tone?: string; height?: number }) {
  const pct = Math.max(0, Math.min(100, (value / (max || 1)) * 100));
  return (
    <div className="meter" style={{ height }}>
      <span className={`meter-fill tone-${tone}`} style={{ width: `${pct}%` }} />
    </div>
  );
}

export function riskTone(score: number) {
  if (score >= 82) return 'red';
  if (score >= 68) return 'orange';
  if (score >= 48) return 'amber';
  return 'sky';
}

export function Kpi(props: { label: string; value: ReactNode; sub?: ReactNode; icon?: ReactNode; tone?: string; children?: ReactNode }) {
  const { label, value, sub, icon, tone = 'slate', children } = props;
  return (
    <div className={cx('kpi', `kpi-${tone}`)}>
      <div className="kpi-top">
        <span className="kpi-label">{label}</span>
        {icon && <span className="kpi-icon">{icon}</span>}
      </div>
      <div className="kpi-value">{value}</div>
      {sub && <div className="kpi-sub">{sub}</div>}
      {children}
    </div>
  );
}

export function Toggle({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label?: string; disabled?: boolean }) {
  return (
    <label className={cx('toggle-wrap', disabled && 'disabled')}>
      <button
        type="button"
        className={cx('toggle', checked && 'on')}
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={() => onChange(!checked)}
      >
        <span className="toggle-knob" />
      </button>
      {label && <span className="toggle-label">{label}</span>}
    </label>
  );
}

export function Empty({ text, icon }: { text: string; icon?: ReactNode }) {
  return (
    <div className="empty">
      {icon}
      <span>{text}</span>
    </div>
  );
}

export function Loader({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="loader">
      <span className="spinner" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorBox({ error }: { error: string }) {
  return <div className="error-box">Unable to load: {error}</div>;
}

export function Donut({ segments, size = 132, thickness = 14, center }: { segments: { value: number; color: string; label?: string }[]; size?: number; thickness?: number; center?: ReactNode }) {
  const total = segments.reduce((a, s) => a + Math.max(0, s.value), 0) || 1;
  const r = (size - thickness) / 2;
  const c = 2 * Math.PI * r;
  let offset = 0;
  return (
    <div className="donut" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="rgba(255,255,255,.06)" strokeWidth={thickness} />
        {segments.map((s, i) => {
          const len = (Math.max(0, s.value) / total) * c;
          const el = (
            <circle
              key={i}
              cx={size / 2}
              cy={size / 2}
              r={r}
              fill="none"
              stroke={s.color}
              strokeWidth={thickness}
              strokeDasharray={`${len} ${c - len}`}
              strokeDashoffset={-offset}
              transform={`rotate(-90 ${size / 2} ${size / 2})`}
              strokeLinecap="butt"
            />
          );
          offset += len;
          return el;
        })}
      </svg>
      {center && <div className="donut-center">{center}</div>}
    </div>
  );
}

export function HBars({ rows, max }: { rows: { label: ReactNode; value: number; color: string; suffix?: ReactNode }[]; max?: number }) {
  const m = max ?? Math.max(1, ...rows.map((r) => r.value));
  return (
    <div className="hbars">
      {rows.map((r, i) => (
        <div className="hbar-row" key={i}>
          <div className="hbar-label">{r.label}</div>
          <div className="hbar-track">
            <span style={{ width: `${(r.value / m) * 100}%`, background: r.color }} />
          </div>
          <div className="hbar-val">{r.suffix ?? r.value}</div>
        </div>
      ))}
    </div>
  );
}

export function fmtTime(ts?: string | null) {
  if (!ts) return '—';
  try {
    const d = new Date(ts);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return ts;
  }
}

export function fmtDateTime(ts?: string | null) {
  if (!ts) return '—';
  try {
    const d = new Date(ts);
    return `${d.toLocaleDateString([], { month: 'short', day: 'numeric' })} ${d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
  } catch {
    return ts;
  }
}

export function fmtAgo(ts?: string | null) {
  if (!ts) return '—';
  const t = new Date(ts).getTime();
  if (Number.isNaN(t)) return '—';
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

export function fmtMs(ms?: number | null) {
  if (ms == null) return '—';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

export function fmtPct(v?: number | null) {
  if (v == null) return '—';
  return `${Number(v).toFixed(1)}%`;
}

export function actionTone(action: string) {
  if (action.startsWith('finding.verified') || action === 'finding.closed' || action === 'job.succeeded' || action === 'run.finished') return 'green';
  if (action.startsWith('job.failed') || action.startsWith('finding.failed') || action.startsWith('job.rollback') || action.startsWith('finding.rolled_back') || action.startsWith('incident.')) return 'red';
  if (action.startsWith('approval') || action === 'finding.decision') return 'amber';
  if (action.startsWith('agent.spawned') || action.startsWith('agent.finished')) return 'sky';
  if (action.startsWith('message')) return 'violet';
  if (action.startsWith('jit.') || action.startsWith('job.')) return 'cyan';
  if (action.startsWith('lab.')) return 'orange';
  return 'slate';
}

export function eventBrief(e: any): string {
  const d = e?.detail || {};
  const cands = [d.content, d.reason, d.detail, d.note, d.message, d.control, d.failure_class, d.outcome, d.decision, d.status];
  for (const c of cands) {
    if (typeof c === 'string' && c.trim()) return c;
  }
  if (e?.entityId) return String(e.entityId);
  return '';
}

export const ROLE_TONE: Record<string, string> = {
  supervisor: 'amber',
  recruiter: 'violet',
  manager: 'sky',
  'patch-intel': 'cyan',
  'risk-scout': 'red',
  'threat-intel': 'orange',
  analyst: 'blue',
  'policy-revalidation': 'amber',
  governance: 'amber',
  provisioner: 'cyan',
  executor: 'green',
  verifier: 'teal',
  recovery: 'red',
  mitigator: 'orange',
  'risk-reassessment': 'sky',
  'incident-manager': 'red',
  scheduler: 'violet',
};
