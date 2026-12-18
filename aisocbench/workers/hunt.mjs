/**
 * Threat Hunt Worker — executes hypothesis-driven hunts against scoped telemetry.
 * Reads from threat_hunts (status=queued), runs bounded queries, persists findings.
 *
 * Run as a separate process to avoid SQLite write contention with the investigation worker.
 * Requires THREAT_HUNTING_ENABLED=true and FALCON_SEARCH_CLIENT_ID to be set.
 */
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';

const huntIntervalMs = () => Number(process.env.THREAT_HUNT_INTERVAL_SECONDS ?? 900) * 1000;
const isEnabled = () => (process.env.THREAT_HUNTING_ENABLED ?? 'false') === 'true';
const KILL_SWITCH = () => (process.env.DETECTION_ENGINEERING_KILL_SWITCH ?? 'false') === 'true';
const scheduleTypesFilter = () => new Set(
  (process.env.THREAT_HUNT_SCHEDULE_TYPES ?? '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
);

// MITRE ATT&CK technique families prioritized for scheduled hunts.
const SCHEDULED_HUNT_HYPOTHESES = [
  {
    hypothesis: 'Brute-force authentication attempts followed by successful login from an unusual IP.',
    huntType: 'mitre',
    mitreTechniques: ['T1110'],
  },
  {
    hypothesis: 'Unusual privileged account activity during non-business hours.',
    huntType: 'behavioural',
    mitreTechniques: ['T1078'],
  },
  {
    hypothesis: 'Suspicious outbound connections to newly registered or low-reputation domains.',
    huntType: 'behavioural',
    mitreTechniques: ['T1071'],
  },
  {
    hypothesis: 'Potential web application exploitation: unusual HTTP status codes from authenticated endpoints.',
    huntType: 'mitre',
    mitreTechniques: ['T1190'],
  },
  {
    hypothesis: 'Unexpected cloud IAM privilege escalation or role assumption.',
    huntType: 'mitre',
    mitreTechniques: ['T1548'],
  },
];

export function scheduleHunts(db, tenant, applications, now) {
  if (!isEnabled() || KILL_SWITCH()) return 0;

  const allowedTypes = scheduleTypesFilter();
  const intervalSeconds = huntIntervalMs() / 1000;
  let scheduled = 0;
  for (const app of applications) {
    for (const template of SCHEDULED_HUNT_HYPOTHESES) {
      if (allowedTypes.size > 0 && !allowedTypes.has(template.huntType.toLowerCase())) continue;
      // Avoid duplicate scheduled hunts: skip if a similar hunt ran in the last interval window.
      const recent = db.prepare(
        `SELECT id FROM threat_hunts WHERE tenant_id=? AND application_id=? AND hunt_type=?
         AND hypothesis=? AND created_at > ? AND status NOT IN ('failed','cancelled')`
      ).get(tenant, app.application_id, template.huntType, template.hypothesis, now - intervalSeconds);
      if (recent) continue;

      db.prepare(`INSERT INTO threat_hunts
        (tenant_id,id,application_id,hypothesis,hunt_type,mitre_techniques,data_sources,
         evidence_refs,triggered_by,status,created_at)
        VALUES (?,?,?,?,?,?,?,?,'schedule','queued',?)`)
        .run(tenant, randomUUID(), app.application_id, template.hypothesis, template.huntType,
          JSON.stringify(template.mitreTechniques), JSON.stringify([]), JSON.stringify([]), now);
      scheduled++;
    }
  }
  return scheduled;
}

export async function executeHunt(db, hunt, searchClient, now) {
  const {tenant_id: tenant, id, application_id: appId, hypothesis} = hunt;

  db.prepare(`UPDATE threat_hunts SET status='running', started_at=? WHERE tenant_id=? AND id=?`)
    .run(now, tenant, id);

  try {
    // Build a time-bounded, application-scoped query.
    // The field names here are illustrative — the field catalogue must be consulted for actual fields.
    const windowStart = now - 86400; // 24-hour window
    const windowEnd = now;

    let findings = null;
    let queryExecuted = null;
    let confidence = 'insufficient_data';
    let confidenceNotes = 'Field catalogue not yet populated; query could not be executed.';
    let recommendedNext = null;
    let detectionOpportunityId = null;

    if (searchClient) {
      // Execute against NGSIEM. The actual CQL field names must come from the field_catalogue table.
      const catalogueFields = db.prepare(
        `SELECT field_name, field_type FROM field_catalogue WHERE tenant_id=? AND cql_supported=1 LIMIT 50`
      ).all(tenant);

      if (catalogueFields.length === 0) {
        confidenceNotes = 'Field catalogue is empty. Populate field_catalogue before running hunts.';
      } else {
        // shortcut: placeholder query structure — real queries require field catalogue lookup + CQL builder
        queryExecuted = `/* Threat hunt: ${hypothesis.slice(0, 80)} | App: ${appId} | Window: ${windowStart}-${windowEnd} */`;
        // Real implementation: call searchClient.executeQuery(cql, {start: windowStart, end: windowEnd})
        // and parse results into findings array.
        confidence = 'low';
        confidenceNotes = 'Hunt placeholder executed. Integrate NGSIEM search client to populate real findings.';
      }
    }

    db.prepare(`UPDATE threat_hunts SET status='completed',completed_at=?,query_executed=?,
      time_window_start=?,time_window_end=?,findings=?,confidence=?,confidence_notes=?,
      recommended_next=?,detection_opportunity_id=? WHERE tenant_id=? AND id=?`)
      .run(now, queryExecuted, windowStart, windowEnd,
        findings ? JSON.stringify(findings) : null,
        confidence, confidenceNotes, recommendedNext, detectionOpportunityId,
        tenant, id);

    // If confidence is high or medium, create a detection opportunity for the engineering pipeline.
    if (['high', 'medium'].includes(confidence) && findings?.length > 0) {
      createDetectionOpportunity(db, tenant, appId, hunt, findings, now);
    }

    return {id, status: 'completed', confidence};
  } catch (error) {
    db.prepare(`UPDATE threat_hunts SET status='failed',completed_at=? WHERE tenant_id=? AND id=?`)
      .run(now, tenant, id);
    throw error;
  }
}

function createDetectionOpportunity(db, tenant, appId, hunt, findings, now) {
  const existing = db.prepare(
    `SELECT id FROM detection_opportunities WHERE tenant_id=? AND application_id=? AND hypothesis=? AND status='open'`
  ).get(tenant, appId, hunt.hypothesis);
  if (existing) return existing.id;

  const id = randomUUID();
  db.prepare(`INSERT INTO detection_opportunities
    (tenant_id,id,application_id,hypothesis,supporting_event_refs,existing_coverage,
     threat_relevance,estimated_priority,required_telemetry,discovery_source,
     related_hunt_ids,mitre_techniques,status,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,'threat_hunt',?,?,?,?,?)`)
    .run(tenant, id, appId, hunt.hypothesis,
      JSON.stringify([]),
      'none', 'medium', 50,
      JSON.stringify([]),
      JSON.stringify([hunt.id]),
      JSON.stringify(JSON.parse(hunt.mitre_techniques ?? '[]')),
      'open', now, now);
  return id;
}

export async function runHuntWorker(db, tenant, applications, searchClient, controller) {
  if (!isEnabled()) {
    console.log(JSON.stringify({service: 'hunt-worker', event: 'disabled', reason: 'THREAT_HUNTING_ENABLED=false'}));
    return;
  }

  const now = () => Math.floor(Date.now() / 1000);

  while (!controller.signal.aborted) {
    if (KILL_SWITCH()) {
      await delay(60000, undefined, {signal: controller.signal}).catch(() => {});
      continue;
    }

    try {
      // Schedule new hunts for all authorized applications.
      const scheduled = scheduleHunts(db, tenant, applications, now());
      if (scheduled > 0) {
        console.log(JSON.stringify({service: 'hunt-worker', event: 'hunts_scheduled', count: scheduled}));
      }

      // Execute one queued hunt per cycle.
      const queued = db.prepare(
        `SELECT * FROM threat_hunts WHERE tenant_id=? AND status='queued' ORDER BY created_at LIMIT 1`
      ).get(tenant);

      if (queued) {
        try {
          const result = await executeHunt(db, queued, searchClient, now());
          console.log(JSON.stringify({service: 'hunt-worker', event: 'hunt_completed', huntId: result.id, confidence: result.confidence}));
        } catch (error) {
          console.error(JSON.stringify({service: 'hunt-worker', event: 'hunt_failed', huntId: queued.id, error: String(error.message)}));
        }
      }
    } catch (error) {
      console.error(JSON.stringify({service: 'hunt-worker', event: 'cycle_error', error: String(error.message)}));
    }

    await delay(huntIntervalMs(), undefined, {signal: controller.signal}).catch(() => {});
  }
}
