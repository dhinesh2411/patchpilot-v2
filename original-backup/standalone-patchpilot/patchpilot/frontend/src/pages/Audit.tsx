import { useMemo, useState } from 'react';
import { CheckCircle2, Download, FileText, Fingerprint, RefreshCw, ShieldCheck, XCircle } from 'lucide-react';
import { useApi } from '../api';
import { Card, Empty, ErrorBox, Loader, actionTone, cx, eventBrief, fmtDateTime } from '../ui';

const ENTITY_TYPES = ['', 'finding', 'job', 'agent', 'message', 'run', 'policy', 'approval', 'system'];

export default function Audit({ tick }: { tick: number }) {
  const [entity, setEntity] = useState('');
  const [verifyNonce, setVerifyNonce] = useState(0);
  const qs = new URLSearchParams({ limit: '200' });
  if (entity) qs.set('entityType', entity);
  const { data, error } = useApi<any>(`/api/events?${qs.toString()}`, tick);
  const { data: verify, error: verifyErr } = useApi<any>('/api/audit/verify', tick + verifyNonce * 1000003);
  const events: any[] = useMemo(() => [...(data?.events || [])].reverse(), [data]);

  if (error) return <ErrorBox error={error} />;

  return (
    <div className="stack">
      <div className="cols-12">
        <Card className="span-4" title="Audit chain integrity" subtitle="SHA-256 hash chain over every event" icon={<Fingerprint size={16} />}
          action={<button className="btn ghost sm" onClick={() => setVerifyNonce((n) => n + 1)}><RefreshCw size={13} /> Verify now</button>}>
          {!verify ? (
            <Loader label="Verifying chain…" />
          ) : verify.valid ? (
            <div className="chain-ok">
              <CheckCircle2 size={34} />
              <div>
                <div className="chain-title">Chain valid</div>
                <div className="muted small">{verify.events} events verified · no gaps, no tampering</div>
                <div className="muted small mono">checked {fmtDateTime(verify.verifiedAt)}</div>
              </div>
            </div>
          ) : (
            <div className="chain-bad">
              <XCircle size={34} />
              <div>
                <div className="chain-title">Chain broken</div>
                <div className="muted small">{verify.error}</div>
              </div>
            </div>
          )}
        </Card>
        <Card className="span-4" title="Immutable trail" subtitle="Append-only, hash-linked records" icon={<ShieldCheck size={16} />}>
          <p className="muted small">
            Every decision, agent spawn, message, job stage, policy edit and approval is appended with the previous event's digest. Altering any historical record invalidates the chain from that point on — the
            <b className="mono"> /api/audit/verify</b> endpoint recomputes the full chain.
          </p>
          <div className="chip-line" style={{ marginTop: 10 }}>
            <span className="soft-chip">events: {verify?.events ?? '…'}</span>
            <span className="soft-chip">genesis: GENESIS</span>
            <span className="soft-chip">hash: SHA-256</span>
          </div>
        </Card>
        <Card className="span-4" title="Export evidence" subtitle="For compliance & incident review" icon={<Download size={16} />}>
          <div className="export-btns">
            <a className="btn ghost" href="/api/audit/export?format=jsonl" download="patchpilot-audit.jsonl"><FileText size={14} /> Download JSONL</a>
            <a className="btn ghost" href="/api/audit/export?format=text" download="patchpilot-audit.txt"><FileText size={14} /> Download text log</a>
          </div>
          <div className="muted small">Response headers carry <span className="mono">X-Audit-Chain-Valid</span> and the event count so exports can be verified offline.</div>
        </Card>
      </div>

      <Card pad={false} title="Audit events" subtitle="Newest first · live-updated from the event stream" icon={<Fingerprint size={16} />}
        action={
          <div className="chips-row" style={{ padding: 0 }}>
            {ENTITY_TYPES.map((t) => (
              <button key={t || 'all'} className={cx('chip', entity === t && 'chip-active')} onClick={() => setEntity(t)}>{t || 'all'}</button>
            ))}
          </div>
        }>
        {!data ? (
          <Loader label="Loading audit trail…" />
        ) : events.length === 0 ? (
          <Empty text="No events recorded yet." />
        ) : (
          <div className="tbl-wrap audit-wrap">
            <table className="tbl audit-tbl">
              <thead>
                <tr><th style={{ width: 64 }}>#</th><th style={{ width: 140 }}>Time</th><th style={{ width: 96 }}>Type</th><th>Actor</th><th style={{ width: 210 }}>Action</th><th>Detail</th><th style={{ width: 110 }}>Hash</th></tr>
              </thead>
              <tbody>
                {events.map((e: any) => (
                  <tr key={e.id}>
                    <td className="mono muted">{e.id}</td>
                    <td className="mono small muted">{fmtDateTime(e.ts)}</td>
                    <td><span className={cx('etype', `et-${e.entityType}`)}>{e.entityType}</span></td>
                    <td className="mono small">{e.actor}</td>
                    <td><span className={cx('act', `act-${actionTone(e.action)}`)}>{e.action}</span></td>
                    <td className="detail-cell">
                      {e.entityId && <span className="mono small muted">{e.entityId} · </span>}
                      <span title={JSON.stringify(e.detail)}>{eventBrief(e) || '—'}</span>
                    </td>
                    <td className="mono small muted" title={`hash ${e.hash}\nprev ${e.prevHash}`}>{String(e.hash || '').slice(0, 10)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="tbl-foot">Showing latest {events.length} events{entity ? ` · filtered to ${entity}` : ''} · polled live every event tick</div>
      </Card>
    </div>
  );
}
