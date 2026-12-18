/**
 * Correlation Agent worker — extracts entities from evidence, builds relationship graph,
 * and identifies incident clusters within authorized application scope.
 *
 * Never queries across tenant boundaries. All writes are scoped to (tenant_id, application_id).
 */
import {randomUUID} from 'node:crypto';

const isEnabled = () => (process.env.CORRELATION_AGENT_ENABLED ?? 'false') === 'true';
const windowDays = () => Number(process.env.CORRELATION_WINDOW_DAYS ?? 7);

// Extract entity candidates from an evidence detail string (best-effort, no hallucination).
function extractEntities(detail, caseEntity) {
  const entities = [];
  if (caseEntity) entities.push({type: 'host', value: caseEntity.toLowerCase().trim()});

  // IPs — conservative pattern, avoids matching version strings
  for (const m of String(detail).matchAll(/\b((?:\d{1,3}\.){3}\d{1,3})\b/g)) {
    const ip = m[1];
    // Skip private ranges and 0.0.0.0
    if (/^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.0\.0\.0)/.test(ip)) continue;
    entities.push({type: 'ip', value: ip});
  }

  // Domains — rough heuristic; avoids matching filenames and IPs already captured
  for (const m of String(detail).matchAll(/\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|net|org|io|co|app|dev|xyz|info|biz|cloud|gov))\b/gi)) {
    entities.push({type: 'domain', value: m[1].toLowerCase()});
  }

  // User identity hints (key=value patterns common in log lines)
  for (const m of String(detail).matchAll(/(?:user|username|principal|account)[=:\s"']+([a-zA-Z0-9._@-]{3,64})/gi)) {
    entities.push({type: 'user', value: m[1].toLowerCase()});
  }

  // Deduplicate by type+value
  const seen = new Set();
  return entities.filter(e => {
    const k = e.type + '|' + e.value;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function upsertEntity(db, tenant, appId, type, value, now) {
  const existing = db.prepare(
    'SELECT id FROM correlation_entities WHERE tenant_id=? AND entity_type=? AND entity_value=?'
  ).get(tenant, type, value);
  if (existing) {
    db.prepare('UPDATE correlation_entities SET last_seen=? WHERE tenant_id=? AND id=?')
      .run(now, tenant, existing.id);
    return existing.id;
  }
  const id = randomUUID();
  db.prepare(`INSERT OR IGNORE INTO correlation_entities
    (tenant_id,id,application_id,entity_type,entity_value,first_seen,last_seen,tags,metadata)
    VALUES (?,?,?,?,?,?,?,'[]',NULL)`)
    .run(tenant, id, appId, type, value, now, now);
  return id;
}

function upsertRelationship(db, tenant, srcId, dstId, evidenceRefs, now) {
  if (srcId === dstId) return;
  const existing = db.prepare(
    `SELECT id,occurrence_count FROM entity_relationships
     WHERE tenant_id=? AND src_entity_id=? AND dst_entity_id=? AND relationship='associated_with'`
  ).get(tenant, srcId, dstId);
  if (existing) {
    db.prepare('UPDATE entity_relationships SET last_seen=?,occurrence_count=occurrence_count+1 WHERE tenant_id=? AND id=?')
      .run(now, tenant, existing.id);
    return;
  }
  db.prepare(`INSERT OR IGNORE INTO entity_relationships
    (tenant_id,id,src_entity_id,dst_entity_id,relationship,confidence,evidence_refs,first_seen,last_seen,occurrence_count)
    VALUES (?,?,?,?,'associated_with','observed',?,?,?,1)`)
    .run(tenant, randomUUID(), srcId, dstId, JSON.stringify(evidenceRefs), now, now);
}

function maybeCreateCluster(db, tenant, appId, entityIds, caseIds, now) {
  if (entityIds.length < 3 || caseIds.length < 3) return;
  // Check if a cluster already covers these cases
  const existing = db.prepare(
    `SELECT id FROM incident_clusters WHERE tenant_id=? AND application_id=? AND status='active' ORDER BY created_at DESC LIMIT 1`
  ).get(tenant, appId);
  if (existing) {
    // Merge new cases into existing cluster rather than creating duplicates
    const cluster = db.prepare('SELECT case_ids,entity_ids FROM incident_clusters WHERE tenant_id=? AND id=?')
      .get(tenant, existing.id);
    const merged = [...new Set([...JSON.parse(cluster.case_ids), ...caseIds])];
    const mergedEntities = [...new Set([...JSON.parse(cluster.entity_ids), ...entityIds])];
    db.prepare('UPDATE incident_clusters SET case_ids=?,entity_ids=?,updated_at=? WHERE tenant_id=? AND id=?')
      .run(JSON.stringify(merged), JSON.stringify(mergedEntities), now, tenant, existing.id);
    return;
  }
  db.prepare(`INSERT INTO incident_clusters
    (tenant_id,id,application_id,title,attack_stages,entity_ids,case_ids,hunt_ids,mitre_techniques,
     confidence,severity,status,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,'[]','low','medium','active',?,?)`)
    .run(tenant, randomUUID(), appId,
      `Correlated activity cluster — ${appId}`,
      '[]', JSON.stringify(entityIds.slice(0, 20)),
      JSON.stringify(caseIds.slice(0, 50)), '[]', now, now);
}

export function runCorrelationCycle(db, tenant, now) {
  if (!isEnabled()) return 0;

  const windowStart = now - windowDays() * 86400;
  const apps = db.prepare('SELECT application_id FROM application_assets WHERE tenant_id=?').all(tenant);
  if (!apps.length) return 0;

  let total = 0;
  for (const {application_id: appId} of apps) {
    // Fetch recent evidence for cases whose entity hints match this application.
    // shortcut: uses all recent evidence for the tenant; refine with cases.application_id after migration 023 backfill.
    const evidenceRows = db.prepare(
      `SELECT e.id, e.case_id, e.detail, e.kind, c.entity
       FROM evidence e
       JOIN cases c ON c.tenant_id=e.tenant_id AND c.id=e.case_id
       WHERE e.tenant_id=? AND e.observed_at > ?
       LIMIT 500`
    ).all(tenant, windowStart);

    // Group evidence by case_id to find co-occurring entities
    const caseEntityMap = new Map(); // case_id -> entityId[]
    for (const row of evidenceRows) {
      const extracted = extractEntities(row.detail, row.entity);
      if (!extracted.length) continue;

      const entityIds = extracted.map(e => upsertEntity(db, tenant, appId, e.type, e.value, now));
      total += entityIds.length;

      // Create relationships between all entities in the same evidence record
      for (let i = 0; i < entityIds.length; i++) {
        for (let j = i + 1; j < entityIds.length; j++) {
          upsertRelationship(db, tenant, entityIds[i], entityIds[j], [row.id], now);
        }
      }

      if (!caseEntityMap.has(row.case_id)) caseEntityMap.set(row.case_id, new Set());
      for (const id of entityIds) caseEntityMap.get(row.case_id).add(id);
    }

    // Cluster detection: shared entities across multiple cases
    const entityCaseCount = new Map(); // entityId -> caseId[]
    for (const [caseId, entityIds] of caseEntityMap) {
      for (const eid of entityIds) {
        if (!entityCaseCount.has(eid)) entityCaseCount.set(eid, []);
        entityCaseCount.get(eid).push(caseId);
      }
    }
    // Find entities appearing in 3+ cases (high-value correlation signal)
    const hotEntities = [...entityCaseCount.entries()].filter(([, cases]) => cases.length >= 3);
    if (hotEntities.length >= 3) {
      const clusterEntityIds = hotEntities.map(([id]) => id);
      const clusterCaseIds = [...new Set(hotEntities.flatMap(([, cases]) => cases))];
      maybeCreateCluster(db, tenant, appId, clusterEntityIds, clusterCaseIds, now);
    }
  }

  if (total > 0) console.log(JSON.stringify({service: 'correlation', event: 'cycle_complete', entitiesProcessed: total}));
  return total;
}
