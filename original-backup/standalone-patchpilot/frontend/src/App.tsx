import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity, BadgeCheck, Fingerprint, LayoutDashboard, Network, Package, Play, Plug, RotateCcw, ShieldAlert, ShieldCheck, SlidersHorizontal, UserCheck, Wifi, WifiOff, Zap,
} from 'lucide-react';
import { postJson, useApi } from './api';
import FindingDrawer from './FindingDrawer';
import Agents from './pages/Agents';
import Approvals from './pages/Approvals';
import Audit from './pages/Audit';
import Compliance from './pages/Compliance';
import Integrations from './pages/Integrations';
import Overview from './pages/Overview';
import Patches from './pages/Patches';
import Policies from './pages/Policies';
import Vulnerabilities from './pages/Vulnerabilities';
import { Toggle, cx } from './ui';

type TabId = 'overview' | 'vulns' | 'patches' | 'agents' | 'approvals' | 'policies' | 'audit' | 'integrations' | 'compliance';

export default function App() {
  const [tab, setTab] = useState<TabId>('overview');
  const [tick, setTick] = useState(0);
  const [liveEvents, setLiveEvents] = useState<any[]>([]);
  const [connected, setConnected] = useState(false);
  const [drawerId, setDrawerId] = useState<string | null>(null);
  const [toast, setToast] = useState<{ msg: string; kind: 'ok' | 'err' } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [lastSeen, setLastSeen] = useState(0);
  const timerRef = useRef<number | null>(null);
  const toastRef = useRef<number | null>(null);
  const connectedRef = useRef(false);
  const tickRef = useRef(0);

  const bump = useCallback(() => setTick((t) => t + 1), []);
  const scheduleRefresh = useCallback(() => {
    if (timerRef.current != null) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      setTick((t) => t + 1);
    }, 650);
  }, []);

  const notify = useCallback((msg: string, kind: 'ok' | 'err' = 'ok') => {
    setToast({ msg, kind });
    if (toastRef.current) window.clearTimeout(toastRef.current);
    toastRef.current = window.setTimeout(() => setToast(null), 4600);
  }, []);

  // Live SSE stream with debounced refresh + polling fallback.
  useEffect(() => {
    let es: EventSource | null = null;
    let poll: number | null = null;
    try {
      es = new EventSource('/api/events/stream');
      es.onopen = () => {
        connectedRef.current = true;
        setConnected(true);
      };
      es.onerror = () => {
        connectedRef.current = false;
        setConnected(false);
      };
      es.addEventListener('change', (msg: any) => {
        try {
          const ev = JSON.parse(msg.data);
          setLastSeen((n) => n + 1);
          setLiveEvents((prev) => [ev, ...prev].slice(0, 80));
          scheduleRefresh();
        } catch {
          /* ignore malformed frames */
        }
      });
    } catch {
      /* EventSource unavailable */
    }
    poll = window.setInterval(() => {
      if (!connectedRef.current) setTick((t) => t + 1);
    }, 3000);
    return () => {
      if (es) es.close();
      if (poll) window.clearInterval(poll);
    };
  }, [scheduleRefresh]);

  useEffect(() => {
    tickRef.current = tick;
  }, [tick]);

  const { data: ov } = useApi<any>('/api/overview', tick);
  const autopilot = !!ov?.run?.autopilot;
  const hitl = !!ov?.run?.hitlEnabled;
  const realTransport = ov?.mode?.execution === 'real';
  const activeRun = ov?.run?.activeRunId || null;

  const toggleHitl = async (next: boolean) => {
    try {
      const res = await postJson('/api/settings', { hitlEnabled: next, actor: 'console-admin' });
      if (!next) {
        const released = res.released?.length || 0;
        notify(released
          ? `Human approvals disabled — zero-HITL active. ${released} pending approval(s) auto-released and dispatched.`
          : 'Human approvals disabled — zero-HITL active: fully automatic, no human approvals.');
      } else {
        notify('Human approval gate enabled — risk ceiling & reboot guards will route to Approvals.');
      }
      bump();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    }
  };

  const runAll = async () => {
    setBusy('run');
    try {
      const res = await postJson('/api/runs', { actor: 'console-analyst' });
      notify(res.run?.prose || 'Autonomous remediation run started');
      bump();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    } finally {
      setBusy(null);
    }
  };

  const toggleAutopilot = async (next: boolean) => {
    try {
      const res = await postJson('/api/autopilot', { enabled: next });
      notify(res.enabled ? `Autopilot enabled — polling every ${res.intervalSeconds}s for un-decided findings` : 'Autopilot disabled');
      bump();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    }
  };

  const reset = async () => {
    if (!window.confirm('Reset the demo estate? Findings, runs, agents and the audit trail return to the seeded baseline.')) return;
    setBusy('reset');
    try {
      await postJson('/api/lab/reset', {});
      setDrawerId(null);
      notify('Demo estate reset — 25 findings, 10 assets, 3 policies');
      bump();
    } catch (e: any) {
      notify(String(e?.message || e), 'err');
    } finally {
      setBusy(null);
    }
  };

  const pendingApprovals = ov?.findings?.awaitingApproval ?? 0;
  const tabs: { id: TabId; label: string; icon: any; badge?: number; badgeTone?: string }[] = [
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    { id: 'vulns', label: 'Vulnerabilities', icon: ShieldAlert, badge: ov?.findings?.open ?? undefined, badgeTone: 'amber' },
    { id: 'patches', label: 'Patches', icon: Package },
    { id: 'agents', label: 'Agents', icon: Network, badge: ov?.agents?.total || undefined, badgeTone: 'sky' },
    { id: 'approvals', label: 'Approvals', icon: UserCheck, badge: pendingApprovals || undefined, badgeTone: 'red' },
    { id: 'policies', label: 'Policies', icon: SlidersHorizontal },
    { id: 'audit', label: 'Audit', icon: Fingerprint },
    { id: 'integrations', label: 'Integrations', icon: Plug },
    { id: 'compliance', label: 'Compliance', icon: BadgeCheck },
  ];

  return (
    <div className="app">
      <div className="topline" />
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand">
            <span className="brand-mark"><ShieldCheck size={19} /></span>
            <div className="brand-text">
              <span className="brand-name">PatchPilot</span>
              <span className="brand-sub">Autonomous Patch Management</span>
            </div>
            <span
              className={cx('mode-pill', realTransport && 'real-tx')}
              title={realTransport ? (ov?.mode?.transport || 'Real SSH/WinRM transport active for configured targets') : 'Simulated demo transport: no host is contacted until real targets are configured in secrets/targets.json.'}
            >
              <Zap size={11} /> {realTransport ? 'REAL TRANSPORT · SSH/WinRM' : 'SIMULATED TRANSPORT'}
            </span>
            {ov && (
              <span
                className={cx('mode-pill', hitl ? 'gate-on' : 'zero-hitl')}
                title={hitl ? 'Human approval gate is ON: policy ceilings and reboot guards pause for approval.' : 'Zero-HITL active: no human approvals — every compatible finding executes automatically under policy.'}
              >
                {hitl ? <UserCheck size={11} /> : <ShieldCheck size={11} />} {hitl ? 'HUMAN APPROVAL GATE ON' : 'ZERO-HITL · FULLY AUTOMATIC'}
              </span>
            )}
          </div>
          <div className="top-actions">
            <span className={cx('live-pill', connected ? 'live-on' : 'live-off')} title={connected ? 'Server-sent event stream connected' : 'SSE disconnected — polling fallback active'}>
              {connected ? <Wifi size={13} /> : <WifiOff size={13} />}
              {connected ? 'Live' : 'Polling'}
              <span className="live-n">{lastSeen}</span>
            </span>
            <Toggle checked={hitl} onChange={toggleHitl} label="Human approvals" />
            <Toggle checked={autopilot} onChange={toggleAutopilot} label="Autopilot" />
            <button className="btn ghost icon-only" onClick={reset} disabled={busy !== null} title="Reset demo estate" aria-label="Reset demo estate">
              <RotateCcw size={15} className={cx(busy === 'reset' && 'spin')} />
            </button>
            <button className="btn primary" onClick={runAll} disabled={busy === 'run' || !!activeRun}>
              {busy === 'run' || activeRun ? <span className="spinner sm" /> : <Play size={14} />}
              {activeRun ? 'Orchestrating…' : 'Run full remediation'}
            </button>
          </div>
        </div>
      </header>

      <div className="shell">
        <section className="hero">
          <div>
            <div className="hero-eyebrow">
              <Activity size={13} />
              {hitl
                ? 'Human approval gate ON · high-impact changes pause for sign-off · full audit chain'
                : 'Zero-HITL · fully automatic remediation · no human approvals · full audit chain'}
            </div>
            <h1>Patch the risks that matter. <span>Automatically.</span></h1>
            <p className="hero-sub">
              Self-spawning agents correlate CVE, EPSS and CISA KEV intelligence, rank findings by business risk, decide inside a deterministic policy boundary, execute in parallel waves and verify every change —
              with rollback, self-recovery and closed-loop evidence. {hitl ? 'High-impact changes wait for a human decision.' : 'No approvals — every compatible finding is patched end-to-end automatically.'} Every action lands in the hash-chained audit trail.
            </p>
          </div>
          <div className="hero-steps">
            {['Ingest', 'Correlate & Score', 'Decide (policy)', 'Provision JIT access', 'Patch in parallel', 'Verify', 'Rollback / Recover', 'Close loop'].map((s, i) => (
              <div className="hero-step" key={s}><span>{i + 1}</span>{s}</div>
            ))}
          </div>
        </section>

        <nav className="tabs">
          {tabs.map((t) => {
            const Icon = t.icon;
            return (
              <button key={t.id} className={cx('tab', tab === t.id && 'tab-active')} onClick={() => setTab(t.id)}>
                <Icon size={15} />
                {t.label}
                {t.badge != null && <span className={cx('tab-badge', `tb-${t.badgeTone || 'slate'}`)}>{t.badge}</span>}
              </button>
            );
          })}
        </nav>

        <main className="page">
          {tab === 'overview' && <Overview tick={tick} liveEvents={liveEvents} onOpenFinding={setDrawerId} goTab={(t) => setTab(t as TabId)} onRun={runAll} busy={busy === 'run' || !!activeRun} />}
          {tab === 'vulns' && <Vulnerabilities tick={tick} onOpenFinding={setDrawerId} />}
          {tab === 'patches' && <Patches tick={tick} />}
          {tab === 'agents' && <Agents tick={tick} />}
          {tab === 'approvals' && <Approvals tick={tick} onChanged={bump} notify={notify} />}
          {tab === 'policies' && <Policies tick={tick} onChanged={bump} notify={notify} />}
          {tab === 'audit' && <Audit tick={tick} />}
          {tab === 'integrations' && <Integrations tick={tick} onChanged={bump} notify={notify} />}
          {tab === 'compliance' && <Compliance tick={tick} />}
        </main>

        <footer className="footer">
          <span><ShieldCheck size={13} /> PatchPilot v1.0 · standalone patch management · LLM agent-driven, policy-bounded</span>
          <span>Reads aisocbench-main &amp; Agentic_SOC-main read-only · never writes to them · <a className="link" href="/docs" target="_blank" rel="noreferrer">API docs</a></span>
        </footer>
      </div>

      <FindingDrawer id={drawerId} tick={tick} onClose={() => setDrawerId(null)} onChanged={bump} notify={notify} />

      {toast && (
        <div className={cx('toast', toast.kind === 'err' ? 'toast-err' : 'toast-ok')} role="status">
          {toast.kind === 'err' ? <ShieldAlert size={15} /> : <ShieldCheck size={15} />}
          <span>{toast.msg}</span>
          <button className="toast-x" onClick={() => setToast(null)}>✕</button>
        </div>
      )}
    </div>
  );
}
