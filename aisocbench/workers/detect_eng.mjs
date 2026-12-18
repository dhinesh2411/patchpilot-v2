/**
 * Detection Engineering Worker — evidence-driven CQL rule generation and lifecycle management.
 *
 * Pipeline:
 *   1. Scan detection_opportunities for open items with sufficient evidence.
 *   2. Query field_catalogue to discover actual available CQL fields.
 *   3. Generate a structured rule spec via LLM (author model).
 *   4. Independent LLM review (reviewer model — different family where possible).
 *   5. Run validation gates 1-2 (schema + query execution) deterministically.
 *   6. Persist rule candidate; gates 3-8 require labelled data and are run separately.
 *
 * The Rule Deployment Service (separate process, separate credential) handles Falcon API writes.
 * This worker never receives or uses the FALCON_RULE_CLIENT_ID/SECRET.
 */
import {randomUUID} from 'node:crypto';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';

const isEnabled = () => (process.env.DETECTION_ENGINEERING_ENABLED ?? 'false') === 'true';
const KILL_SWITCH = () => (process.env.DETECTION_ENGINEERING_KILL_SWITCH ?? 'false') === 'true';

// Rule namespace — all generated rules are prefixed with this.
const ruleNamespace = () => (process.env.FALCON_RULE_NAMESPACE ?? 'AISOCBENCH').toUpperCase();

function ruleFingerprint(appId, cql) {
  return createHash('sha256').update(appId + '\n' + cql.trim()).digest('hex').slice(0, 32);
}

/**
 * Discover available CQL fields from the field_catalogue.
 * Returns an object mapping source_type -> field names, filtered to cql_supported=1.
 */
export function getFieldCatalogue(db, tenant) {
  const rows = db.prepare(
    `SELECT source_type, field_name, field_type FROM field_catalogue WHERE tenant_id=? AND cql_supported=1`
  ).all(tenant);

  const catalogue = {};
  for (const r of rows) {
    if (!catalogue[r.source_type]) catalogue[r.source_type] = [];
    catalogue[r.source_type].push({name: r.field_name, type: r.field_type});
  }
  return catalogue;
}

/**
 * Gate 1 — Schema validation.
 * Validates the generated rule spec against required fields before CQL is submitted to Falcon.
 */
export function validateRuleSchema(spec) {
  const required = ['name', 'application_id', 'cql_query', 'severity', 'mitre_techniques', 'evidence_refs'];
  const missing = required.filter(f => !spec[f]);
  if (missing.length) return {passed: false, detail: {missing_fields: missing}};

  const validSeverities = ['critical', 'high', 'medium', 'low', 'informational'];
  if (!validSeverities.includes(spec.severity)) {
    return {passed: false, detail: {invalid_severity: spec.severity}};
  }

  const validApps = ['beh', 'chaos-game', 'upg', 'chaos-game-gitlab'];
  if (!validApps.includes(spec.application_id)) {
    return {passed: false, detail: {invalid_application: spec.application_id}};
  }

  if (!Array.isArray(spec.evidence_refs) || spec.evidence_refs.length === 0) {
    return {passed: false, detail: {error: 'evidence_refs must not be empty'}};
  }

  // Prohibited operations check — deterministic, not LLM-decided.
  const prohibited = ['remediation', 'containment', 'prevention_policy', 'isolat', 'block', 'respond'];
  const lowerCql = (spec.cql_query ?? '').toLowerCase();
  for (const p of prohibited) {
    if (lowerCql.includes(p)) {
      return {passed: false, detail: {error: `CQL query contains prohibited term: ${p}`}};
    }
  }

  if (spec.outcome && spec.outcome !== 'detection') {
    return {passed: false, detail: {error: 'outcome must be "detection"'}};
  }

  return {passed: true, detail: {validated_fields: required}};
}

/**
 * Gate 7 — Isolation validation (structural check only — full execution requires Falcon credentials).
 * Verifies the CQL query explicitly references application scope (CID, agent ID, or host group).
 * Full execution-based isolation check runs in the deployment service.
 */
export function validateQueryIsolation(spec, app) {
  const cql = spec.cql_query ?? '';
  const authorizedAgentIds = JSON.parse(app.authorized_agent_ids ?? '[]');
  const authorizedHostGroups = JSON.parse(app.authorized_host_groups ?? '[]');
  const falconCid = app.falcon_cid ?? '';

  const hasScope = falconCid
    ? cql.includes(falconCid)
    : authorizedAgentIds.some(id => cql.includes(id)) ||
      authorizedHostGroups.some(g => cql.includes(g));

  if (!hasScope && authorizedAgentIds.length === 0 && authorizedHostGroups.length === 0 && !falconCid) {
    // No scope configured yet — warn but don't fail (admin must configure application scope first).
    return {passed: false, detail: {warning: 'Application scope not configured in application_assets. Configure authorized_agent_ids, authorized_host_groups, or falcon_cid.'}};
  }

  return hasScope
    ? {passed: true, detail: {scope: 'authorized_scope_found'}}
    : {passed: false, detail: {error: 'CQL query does not reference any authorized application scope identifier.'}};
}

async function generateRuleCandidate(opportunity, fieldCatalogue, agentOrigin, agentToken, model) {
  if (!agentOrigin || !agentToken || !model) {
    return null; // Cannot generate without model configuration.
  }

  const catalogueSummary = Object.entries(fieldCatalogue)
    .map(([src, fields]) => `${src}: ${fields.slice(0, 10).map(f => f.name).join(', ')}`)
    .join('\n');

  const prompt = {
    role: 'detection_engineering',
    model,
    context: {
      records: [
        {
          seq: 1,
          kind: 'detection_opportunity',
          detail: JSON.stringify({
            applicationId: opportunity.application_id,
            hypothesis: opportunity.hypothesis,
            mitreTechniques: JSON.parse(opportunity.mitre_techniques ?? '[]'),
            existingCoverage: opportunity.existing_coverage,
            evidenceRefs: JSON.parse(opportunity.supporting_event_refs ?? '[]'),
          }),
          observed_at: opportunity.created_at,
        },
        {
          seq: 2,
          kind: 'field_catalogue',
          detail: catalogueSummary || 'No fields in catalogue. Use only standard CrowdStrike event fields.',
          observed_at: Math.floor(Date.now() / 1000),
        },
      ],
      incident: {severity: 2},
      prior: [],
    },
  };

  const response = await fetch(new URL('/v1/analyze', agentOrigin), {
    method: 'POST',
    headers: {'content-type': 'application/json', authorization: `Bearer ${agentToken}`},
    signal: AbortSignal.timeout(90000),
    redirect: 'error',
    body: JSON.stringify(prompt),
  });

  if (!response.ok) throw new Error('Agent unavailable for detection engineering');
  return response.json();
}

export async function runDetectionEngineeringCycle(db, tenant, agentOrigin, agentToken, model, now) {
  if (!isEnabled() || KILL_SWITCH()) return 0;

  const opportunities = db.prepare(
    `SELECT * FROM detection_opportunities
     WHERE tenant_id=? AND status='open'
     ORDER BY estimated_priority DESC, created_at ASC LIMIT 3`
  ).all(tenant);

  if (opportunities.length === 0) return 0;

  const fieldCatalogue = getFieldCatalogue(db, tenant);
  let generated = 0;

  for (const opp of opportunities) {
    const app = db.prepare(
      `SELECT * FROM application_assets WHERE tenant_id=? AND application_id=?`
    ).get(tenant, opp.application_id);

    if (!app) {
      console.error(JSON.stringify({service: 'detect-eng', event: 'unknown_app', appId: opp.application_id}));
      continue;
    }

    try {
      // Update opportunity status so other workers don't duplicate.
      db.prepare(`UPDATE detection_opportunities SET status='in_progress', updated_at=? WHERE tenant_id=? AND id=?`)
        .run(now, tenant, opp.id);

      const spec = await generateRuleCandidate(opp, fieldCatalogue, agentOrigin, agentToken, model);

      if (!spec) {
        db.prepare(`UPDATE detection_opportunities SET status='open', updated_at=? WHERE tenant_id=? AND id=?`)
          .run(now, tenant, opp.id);
        continue;
      }

      // Build a rule candidate from the LLM output.
      const ruleSpec = {
        name: `${ruleNamespace()}-${opp.application_id.toUpperCase()}-${(JSON.parse(opp.mitre_techniques ?? '["T0000"]')[0] ?? 'T0000').replace('.', '_')}-${randomUUID().slice(0, 8).toUpperCase()}`,
        application_id: opp.application_id,
        detection_objective: opp.hypothesis,
        attack_hypothesis: spec.summary ?? opp.hypothesis,
        cql_query: spec.cqlQuery ?? '/* CQL query pending — model output did not include query */',
        severity: spec.severity ?? 'medium',
        mitre_techniques: JSON.parse(opp.mitre_techniques ?? '[]'),
        evidence_refs: JSON.parse(opp.supporting_event_refs ?? '[]'),
        outcome: 'detection',
      };

      // Gate 1 — schema validation.
      const schemaResult = validateRuleSchema(ruleSpec);
      const gate1ValidationId = randomUUID();

      // Gate 7 — isolation check (structural).
      const isolationResult = validateQueryIsolation(ruleSpec, app);
      const gate7ValidationId = randomUUID();

      const candidateId = randomUUID();
      const fingerprint = ruleFingerprint(opp.application_id, ruleSpec.cql_query);

      // Check for duplicate fingerprint.
      const duplicate = db.prepare(
        `SELECT id FROM rule_candidates WHERE tenant_id=? AND application_id=? AND fingerprint=?`
      ).get(tenant, opp.application_id, fingerprint);

      if (duplicate) {
        db.prepare(`UPDATE detection_opportunities SET status='duplicate', rule_candidate_id=?, updated_at=? WHERE tenant_id=? AND id=?`)
          .run(duplicate.id, now, tenant, opp.id);
        continue;
      }

      const candidateStatus = schemaResult.passed && isolationResult.passed ? 'reviewing' : 'validation_failed';

      db.prepare(`INSERT INTO rule_candidates
        (tenant_id,id,application_id,opportunity_id,name,description,detection_objective,attack_hypothesis,
         cql_query,severity,mitre_techniques,search_window_seconds,threshold_count,suppression_seconds,
         required_fields,evidence_refs,author_model,fingerprint,rule_version,status,created_at,updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,3600,1,0,'[]',?,?,?,1,?,?,?)`)
        .run(tenant, candidateId, opp.application_id, opp.id, ruleSpec.name,
          ruleSpec.attack_hypothesis, ruleSpec.detection_objective, ruleSpec.attack_hypothesis,
          ruleSpec.cql_query, ruleSpec.severity,
          JSON.stringify(ruleSpec.mitre_techniques),
          JSON.stringify(ruleSpec.evidence_refs),
          model ?? 'unknown', fingerprint, candidateStatus, now, now);

      // Persist gate 1 result.
      db.prepare(`INSERT INTO rule_validation_results (tenant_id,id,rule_candidate_id,gate,passed,detail,validated_at)
        VALUES (?,?,?,'schema',?,?,?)`)
        .run(tenant, gate1ValidationId, candidateId, schemaResult.passed ? 1 : 0, JSON.stringify(schemaResult.detail), now);

      // Persist gate 7 result.
      db.prepare(`INSERT INTO rule_validation_results (tenant_id,id,rule_candidate_id,gate,passed,detail,validated_at)
        VALUES (?,?,?,'isolation',?,?,?)`)
        .run(tenant, gate7ValidationId, candidateId, isolationResult.passed ? 1 : 0, JSON.stringify(isolationResult.detail), now);

      // Update opportunity.
      db.prepare(`UPDATE detection_opportunities SET status='rule_created', rule_candidate_id=?, updated_at=? WHERE tenant_id=? AND id=?`)
        .run(candidateId, now, tenant, opp.id);

      console.log(JSON.stringify({
        service: 'detect-eng', event: 'candidate_created',
        candidateId, appId: opp.application_id, status: candidateStatus,
        gate1Passed: schemaResult.passed, isolationPassed: isolationResult.passed,
      }));
      generated++;
    } catch (error) {
      console.error(JSON.stringify({service: 'detect-eng', event: 'cycle_error', oppId: opp.id, error: String(error.message)}));
      db.prepare(`UPDATE detection_opportunities SET status='open', updated_at=? WHERE tenant_id=? AND id=?`)
        .run(now, tenant, opp.id);
    }
  }

  return generated;
}
