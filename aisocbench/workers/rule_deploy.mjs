/**
 * Rule Deployment Service — the ONLY component that accesses FALCON_RULE_CLIENT_ID/SECRET.
 * Makes no LLM calls. All authorization is deterministic policy enforcement.
 *
 * SECURITY: Never pass FALCON_RULE_CLIENT_ID or FALCON_RULE_SECRET to any LLM,
 * agent service, or investigation worker. Load them here and nowhere else.
 */
import {randomUUID} from 'node:crypto';
import {resolveRuleDeployConfig} from './config.mjs';

// Deterministic policy gates — no LLM involvement.
function policyCheck(candidate, authorizedApps) {
  const errors = [];
  if (!authorizedApps.has((candidate.application_id ?? '').toLowerCase())) {
    errors.push('application_id not in authorized scope');
  }
  if (!candidate.validation_passed) errors.push('validation_passed is not true');
  if (candidate.gate_scores == null) errors.push('gate_scores missing');
  else {
    const scores = typeof candidate.gate_scores === 'string' ? JSON.parse(candidate.gate_scores) : candidate.gate_scores;
    // Gates 1 and 7 are deterministic and must pass; others are advisory until fully wired
    if (!scores.gate1) errors.push('gate1 (schema) did not pass');
    if (!scores.gate7) errors.push('gate7 (query isolation) did not pass');
  }
  if (candidate.fingerprint == null) errors.push('fingerprint missing');
  // Prohibited capabilities check
  const def = typeof candidate.rule_definition === 'string' ? JSON.parse(candidate.rule_definition) : candidate.rule_definition;
  const prohibited = def?.response_actions ?? [];
  if (prohibited.length > 0) errors.push('response_actions are prohibited');
  return errors;
}

let _falconToken = null;
let _falconTokenExpiry = 0;

async function getFalconToken(cfg) {
  if (_falconToken && Date.now() < _falconTokenExpiry - 30000) return _falconToken;
  if (!cfg.clientId || !cfg.clientSecret) throw new Error('Rule deployment credentials not configured');
  const body = new URLSearchParams({client_id: cfg.clientId, client_secret: cfg.clientSecret});
  const res = await fetch(`${cfg.baseUrl}/oauth2/token`, {method: 'POST', body});
  if (!res.ok) throw new Error(`Falcon auth failed: ${res.status}`);
  const data = await res.json();
  _falconToken = data.access_token;
  _falconTokenExpiry = Date.now() + (data.expires_in ?? 1800) * 1000;
  return _falconToken;
}

async function findExistingRule(token, name, baseUrl) {
  const res = await fetch(
    `${baseUrl}/correlation-rules/queries/rules/v1?filter=name:'${encodeURIComponent(name)}'`,
    {headers: {Authorization: `Bearer ${token}`}}
  );
  if (!res.ok) return null;
  const data = await res.json();
  return data.resources?.[0] ?? null;
}

async function deployToFalcon(token, def, appId, baseUrl) {
  const ruleName = `aisocbench_${appId}_${def.rule_id ?? randomUUID().slice(0, 8)}`;
  const existing = await findExistingRule(token, ruleName, baseUrl);

  const payload = {
    name: ruleName,
    description: def.description ?? 'AISOCBench auto-generated detection rule',
    status: 'disabled', // Always deploy disabled first (canary/shadow pattern)
    rules: [{
      name: ruleName,
      description: def.description ?? '',
      query: def.cql_query,
      severity: def.severity ?? 'medium',
    }]
  };

  let ruleId;
  if (existing) {
    const res = await fetch(`${baseUrl}/correlation-rules/entities/rules/v1`, {
      method: 'PATCH',
      headers: {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json'},
      body: JSON.stringify({...payload, id: existing})
    });
    if (!res.ok) throw new Error(`Falcon rule update failed: ${res.status}`);
    ruleId = existing;
  } else {
    const res = await fetch(`${baseUrl}/correlation-rules/entities/rules/v1`, {
      method: 'POST',
      headers: {Authorization: `Bearer ${token}`, 'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    if (!res.ok) throw new Error(`Falcon rule creation failed: ${res.status}`);
    const data = await res.json();
    ruleId = data.resources?.[0]?.id;
  }

  // Confirm rule exists in Falcon before recording success
  const confirmRes = await fetch(
    `${baseUrl}/correlation-rules/entities/rules/v1?ids=${encodeURIComponent(ruleId)}`,
    {headers: {Authorization: `Bearer ${token}`}}
  );
  if (!confirmRes.ok || !(await confirmRes.json()).resources?.[0]) {
    throw new Error(`Falcon rule confirmation failed for ${ruleId}`);
  }
  return ruleId;
}

export async function runRuleDeploymentCycle(db, tenant, now) {
  const cfg = resolveRuleDeployConfig();
  if (!cfg.enabled) return 0;
  if (!cfg.clientId || !cfg.clientSecret) {
    console.log(JSON.stringify({service: 'rule_deploy', event: 'credentials_missing', note: 'Set FALCON_RULE_CLIENT_ID and FALCON_RULE_CLIENT_SECRET'}));
    return 0;
  }

  // Candidates that passed validation and have not been deployed
  const candidates = db.prepare(
    `SELECT rc.*, ra.application_id
     FROM rule_candidates rc
     JOIN detection_opportunities dop ON dop.tenant_id=rc.tenant_id AND dop.id=rc.opportunity_id
     JOIN application_assets ra ON ra.tenant_id=rc.tenant_id AND ra.application_id=dop.application_id
     WHERE rc.tenant_id=? AND rc.validation_passed=1 AND rc.status='validated'
     ORDER BY rc.created_at ASC LIMIT ?`
  ).all(tenant, cfg.maxRules);

  let deployed = 0;
  for (const candidate of candidates) {
    const errors = policyCheck(candidate, cfg.authorizedApps);
    if (errors.length) {
      console.log(JSON.stringify({service: 'rule_deploy', event: 'policy_rejected', candidate_id: candidate.id, errors}));
      db.prepare('UPDATE rule_candidates SET status=? WHERE tenant_id=? AND id=?').run('policy_rejected', tenant, candidate.id);
      continue;
    }

    try {
      const token = await getFalconToken(cfg);
      const def = typeof candidate.rule_definition === 'string' ? JSON.parse(candidate.rule_definition) : candidate.rule_definition;
      const falconRuleId = await deployToFalcon(token, def, candidate.application_id, cfg.baseUrl);

      db.prepare('UPDATE rule_candidates SET status=? WHERE tenant_id=? AND id=?').run('deployed', tenant, candidate.id);
      db.prepare(`INSERT INTO rule_deployments
        (tenant_id,id,rule_candidate_id,application_id,falcon_rule_id,deployed_at,deployment_mode,
         alert_volume_24h,alert_volume_7d,status,created_at)
        VALUES (?,?,?,?,?,?,?,0,0,'active',?)`)
        .run(tenant, randomUUID(), candidate.id, candidate.application_id, falconRuleId, now, 'disabled', now);

      console.log(JSON.stringify({service: 'rule_deploy', event: 'rule_deployed', falcon_rule_id: falconRuleId, application_id: candidate.application_id}));
      deployed++;
    } catch (err) {
      console.error(JSON.stringify({service: 'rule_deploy', event: 'deployment_failed', candidate_id: candidate.id, error: err.message}));
    }
  }

  return deployed;
}
