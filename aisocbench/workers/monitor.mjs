/**
 * Health monitor — emits structured JSON metrics every 60 s.
 * Consumed by Prometheus/Grafana via log-scraping or a sidecar exporter.
 */

export function emitHealthMetrics(db, tenant, workerHeartbeats, now) {
  const h1 = now - 3600, h24 = now - 86400;

  const casesH1  = db.prepare('SELECT count(*) n FROM cases WHERE tenant_id=? AND created_at>?').get(tenant, h1)?.n ?? 0;
  const casesH24 = db.prepare('SELECT count(*) n FROM cases WHERE tenant_id=? AND created_at>?').get(tenant, h24)?.n ?? 0;
  const evidenceH1 = db.prepare('SELECT count(*) n FROM evidence WHERE tenant_id=? AND observed_at>?').get(tenant, h1)?.n ?? 0;
  const quarantineH24 = db.prepare('SELECT count(*) n FROM alert_quarantine WHERE tenant_id=? AND quarantined_at>?').get(tenant, h24)?.n ?? 0;

  const candidatesByStatus = Object.fromEntries(
    db.prepare('SELECT status, count(*) n FROM rule_candidates WHERE tenant_id=? GROUP BY status').all(tenant)
      .map(r => [r.status, r.n])
  );
  const huntsByStatus = Object.fromEntries(
    db.prepare('SELECT status, count(*) n FROM threat_hunts WHERE tenant_id=? GROUP BY status').all(tenant)
      .map(r => [r.status, r.n])
  );

  // SQLite page_count * page_size = DB bytes (WAL mode: approximate)
  const dbBytes = (() => {
    try {
      const pc = db.prepare('PRAGMA page_count').get();
      const ps = db.prepare('PRAGMA page_size').get();
      return (pc?.page_count ?? 0) * (ps?.page_size ?? 4096);
    } catch { return null; }
  })();

  const staleSec = 300; // workers absent >5 min are stalled
  const workerStatus = Object.fromEntries(
    Object.entries(workerHeartbeats).map(([k, ts]) => [k, {lastSeen: ts, stalled: (now * 1000 - ts) > staleSec * 1000}])
  );

  console.log(JSON.stringify({
    service: 'monitor', event: 'health', timestamp: now,
    metrics: {
      cases: {last1h: casesH1, last24h: casesH24},
      evidence: {last1h: evidenceH1},
      quarantine: {last24h: quarantineH24},
      ruleCandidates: candidatesByStatus,
      threatHunts: huntsByStatus,
      dbBytes,
      workers: workerStatus,
    },
  }));
}

export function startMonitor(db, tenant, workerHeartbeats) {
  const now = () => Math.floor(Date.now() / 1000);
  // Emit immediately on startup, then every 60 s.
  emitHealthMetrics(db, tenant, workerHeartbeats, now());
  return setInterval(() => {
    try { emitHealthMetrics(db, tenant, workerHeartbeats, now()); }
    catch (e) { console.error(JSON.stringify({service: 'monitor', event: 'error', error: String(e.message)})); }
  }, 60000);
}
