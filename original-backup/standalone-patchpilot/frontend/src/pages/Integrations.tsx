import { useState } from 'react';
import { Beaker, Database, Flame, GitMerge, Plug, RefreshCw, Server, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';
import { postJson, useApi } from '../api';
import { Card, ErrorBox, Loader, StatusPill, cx, fmtDateTime } from '../ui';

type Props = { tick: number; onChanged: (msg?: string) => void; notify: (msg: string, kind?: 'ok' | 'err') => void };

export default function Integrations({ tick, onChanged, notify }: Props) {
  const { data, error } = useApi<any>('/api/integrations', tick);
  const [busy, setBusy] = useState<string | null>(null);
  const [last, setLast] = useState<string>('');

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loader label="Loading integrations…" />;
  const ais = data.neighbours?.aisocbench;
  const agentic = data.neighbours?.agenticSoc;

  const call = async (key: string, path: string, body: any, okMsg: (r: any) => string) => {
    setBusy(key);
    try {
      const res = await postJson(path, body);
      const msg = okMsg(res);
      setLast(msg);
      notify(msg, res?.ok === false ? 'err' : 'ok');
      onChanged();
    } catch (e: any) {
      const msg = String(e?.message || e);
      setLast(msg);
      notify(msg, 'err');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="stack">
      <div className="cols-12">
        <Card className="span-6" title="aisocbench-main · read-only" subtitle="Primary SOC investigation workbench — application registry & case context" icon={<Database size={16} />}
          action={<StatusPill status={ais?.connected ? 'connected' : 'disconnected'} />}>
          <div className="kv-grid">
            <div><span className="k">API origin</span><span className="mono small">{ais?.api}</span></div>
            <div><span className="k">SQLite (mode=ro)</span><span className="mono small clamp1">{ais?.db}</span></div>
            <div><span className="k">Tenant</span><span className="mono small">{ais?.tenant}</span></div>
            <div><span className="k">Cases / evidence</span><span className="mono small">{ais?.counts?.cases ?? '—'} / {ais?.counts?.evidence ?? '—'}</span></div>
          </div>
          <div className="chip-line" style={{ margin: '10px 0' }}>
            {(ais?.applications || []).map((a: any) => (
              <span className="code-chip" key={a.application_id}>{a.application_id} · {a.name} · {a.criticality}</span>
            ))}
          </div>
          <button className="btn primary sm" disabled={busy === 'ais'} onClick={() => call('ais', '/api/pull/aisocbench', {}, (r) => r.ok ? `aisocbench → ingested ${r.created} new / ${r.updated} refreshed application assets` : `aisocbench pull failed: ${r.error}`)}>
            <RefreshCw size={13} /> Pull application assets (read-only)
          </button>
          <p className="muted small" style={{ marginTop: 8 }}>PatchPilot opens the neighbour database in SQLite read-only mode and never writes to it. Assets arrive tagged <span className="mono">aisocbench</span> and mapped to their application registry scope.</p>
        </Card>

        <Card className="span-6" title="Agentic_SOC-main · read-only" subtitle="Autonomous alert triage console — case & model context" icon={<GitMerge size={16} />}
          action={<StatusPill status={agentic?.connected ? 'connected' : 'disconnected'} />}>
          <div className="kv-grid">
            <div><span className="k">API origin</span><span className="mono small">{agentic?.api}</span></div>
            <div><span className="k">LLM mode</span><span className="mono small">{agentic?.llm || '—'}</span></div>
            <div><span className="k">Last snapshot</span><span className="mono small">{fmtDateTime(data.neighbours?.snapshot?.fetched_at)}</span></div>
            <div><span className="k">Cases mirrored</span><span className="mono small">{data.neighbours?.snapshot?.cases ?? '—'}</span></div>
          </div>
          <div className="chip-line" style={{ margin: '10px 0' }}>
            {Object.entries(data.neighbours?.snapshot?.by_status || {}).map(([k, v]: any) => <span className="soft-chip" key={k}>{k}: {v}</span>)}
            {!data.neighbours?.snapshot && <span className="muted small">No snapshot yet — pull to mirror the current case feed.</span>}
          </div>
          <button className="btn primary sm" disabled={busy === 'ag'} onClick={() => call('ag', '/api/pull/agentic-soc', {}, (r) => r.ok ? `Agentic SOC snapshot stored (${r.snapshot.cases} cases)` : `Agentic SOC unreachable: ${r.error}`)}>
            <RefreshCw size={13} /> Pull case snapshot (read-only)
          </button>
          <p className="muted small" style={{ marginTop: 8 }}>Read-only GET calls to <span className="mono">/api/meta</span> and <span className="mono">/api/cases</span>; snapshots land in PatchPilot's local store and audit trail.</p>
        </Card>
      </div>

      <div className="notice">
        <div className="notice-icon"><Beaker size={16} /></div>
        <div>
          <b>Lab controls — simulated transport only.</b>
          <div className="muted small">No real server, scanner or endpoint is contacted. Every lab action is written to the audit chain just like production orchestration.</div>
          <div className="lab-actions">
            <button className="btn sm" disabled={busy === 'demo-tenable'} onClick={() => call('demo-tenable', '/api/lab/ingest-demo', { source: 'tenable' }, (r) => `Demo Tenable scan ingested: +${r.summary.created} new finding(s), ${r.summary.assets_created} new asset(s)`)}>
              <Server size={13} /> Ingest demo Tenable scan
            </button>
            <button className="btn sm" disabled={busy === 'demo-r7'} onClick={() => call('demo-r7', '/api/lab/ingest-demo', { source: 'rapid7' }, (r) => `Demo Rapid7 scan ingested: +${r.summary.created} new finding(s)`)}>
              <Server size={13} /> Ingest demo Rapid7 scan
            </button>
            <button className="btn sm" disabled={busy === 'demo-trivy'} onClick={() => call('demo-trivy', '/api/lab/ingest-demo', { source: 'trivy' }, (r) => `Demo Trivy scan ingested: +${r.summary.created} new finding(s), ${r.summary.assets_created} new asset(s)`)}>
              <Server size={13} /> Ingest demo Trivy scan
            </button>
            <button className="btn sm" disabled={busy === 'rce'} onClick={() => call('rce', '/api/lab/rce/execute', { hostname: 'web-prod-01', cve: 'CVE-2021-44228' }, (r) => r.ok ? `Simulated RCE on ${r.hostname} for ${r.cve} — ${r.verdict} by simulated response policy` : r.message || 'no target')}>
              <Flame size={13} /> Simulate RCE attempt (blocked)
            </button>
            <button className="btn sm danger-ghost" disabled={busy === 'reset'} onClick={() => call('reset', '/api/lab/reset', {}, () => 'Demo estate reset — 25 findings, 10 assets, 3 policies, clean audit trail')}>
              <RefreshCw size={13} /> Reset demo estate
            </button>
          </div>
          {last && <div className="lab-result"><Terminal size={13} /> {last}</div>}
        </div>
      </div>

      <Card title="MCP & enterprise integration map" subtitle="What is live, simulated or ready for a real adapter" icon={<Plug size={16} />}>
        <div className="integ-grid">
          {data.items.map((i: any) => (
            <div className="integ-card" key={i.id}>
              <div className="integ-head">
                <div>
                  <div className="integ-name">{i.name}</div>
                  <div className="muted small">{i.category}</div>
                </div>
                <StatusPill status={String(i.status).toLowerCase().replace(/\s+/g, '_')} tone={i.status === 'connected' || i.status === 'enabled' || i.status === 'active' ? 'green' : i.status === 'available' || i.status === 'simulated' ? 'sky' : i.status === 'idle' ? 'amber' : 'slate'} />
              </div>
              <div className="chip-line">
                {(i.capabilities || []).map((c: string) => <span className="soft-chip" key={c}>{c}</span>)}
              </div>
              <div className="integ-meta"><span className="k">Mode</span> {i.mode}</div>
              <div className="integ-meta"><span className="k">Endpoint</span> <span className="mono small">{i.endpoint}</span></div>
              <div className="integ-note muted small">{i.note}</div>
            </div>
          ))}
        </div>
      </Card>

      <div className="cols-12">
        <Card className="span-6" title="MCP tool surfaces" subtitle="Read-only discovery & invocation model" icon={<ShieldCheck size={16} />}>
          <ul className="bullet-list">
            <li><b>CrowdStrike Falcon MCP</b> — read-only surface for Spotlight exposure findings, host context, prevention/firewall posture and detection lookups; the demo estate mirrors these fields.</li>
            <li><b>Scanner MCP / ingestion webhook</b> — CrowdStrike Spotlight, Rapid7 InsightVM, Tenable/Nessus and generic JSON normalisers post findings to <span className="mono">/api/ingest/scanner</span>.</li>
            <li><b>Vault / JIT broker</b> — execution recruits a provisioner agent that mints a short-lived, least-privilege, upgrade-only session lease (900s) per job; auto-revoked on job end.</li>
            <li><b>Policy & audit</b> — deterministic decision API (<span className="mono">/api/policies</span>) and hash-chained audit export for SIEM/ITSM ingestion.</li>
            <li><b>Neighbour context</b> — application registry and criticality from aisocbench-main; alert triage outcomes from Agentic_SOC-main — both read-only.</li>
          </ul>
        </Card>
        <Card className="span-6" title="Deploying the full stack" subtitle="Compose topology" icon={<ShieldAlert size={16} />}>
          <div className="code-block">
{`# Standalone (this project)
patch-management/
  backend/    FastAPI on :8002   — orchestrator, policy, audit, collector
  frontend/   Vite React on :4175 — PatchPilot console
  docker-compose.yml (db + backend + frontend)

# Existing neighbours (untouched, still running)
aisocbench-main     :4190 console / :8000 API / SQLite
Agentic_SOC-main    :5173 console / :8010 API (locally) / :8000 default`}
          </div>
          <p className="muted small" style={{ marginTop: 10 }}>
            Integration guide: <span className="mono">patch-management/INTEGRATION_GUIDE.md</span> · API: <a className="link" href="/docs" target="_blank" rel="noreferrer">/docs</a> · architecture: <span className="mono">patch-management/ARCHITECTURE.md</span>
          </p>
        </Card>
      </div>
    </div>
  );
}
