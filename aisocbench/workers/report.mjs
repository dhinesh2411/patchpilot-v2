// Tenant-scoped investigation context and the structured (v2) analyst report.
//
// Context records are read-only summaries of this tenant's own history (similar cases, internal indicator sightings,
// accounts seen elsewhere). Each has a stable ID so the model can cite it and citation validation still applies.
// The structured report only restates stored evidence, source ATT&CK mappings and cited model output: sections without
// supporting data are marked skipped, never filled in.

const TACTICS = {
  reconnaissance: ['TA0043', 'T1589 T1590 T1591 T1592 T1593 T1594 T1595 T1596 T1597 T1598'],
  'resource-development': ['TA0042', 'T1583 T1584 T1585 T1586 T1587 T1588 T1608'],
  'initial-access': ['TA0001', 'T1078 T1133 T1189 T1190 T1195 T1199 T1200 T1566 T1091'],
  execution: ['TA0002', 'T1047 T1053 T1059 T1106 T1129 T1203 T1204 T1559 T1569 T1609 T1610'],
  persistence: ['TA0003', 'T1098 T1136 T1137 T1176 T1197 T1505 T1543 T1546 T1547 T1554 T1574'],
  'privilege-escalation': ['TA0004', 'T1068 T1134 T1484 T1548 T1611'],
  'defense-evasion': ['TA0005', 'T1006 T1014 T1027 T1036 T1055 T1070 T1112 T1127 T1140 T1202 T1207 T1211 T1216 T1218 T1220 T1221 T1222 T1480 T1497 T1550 T1553 T1556 T1562 T1564 T1578 T1601 T1620'],
  'credential-access': ['TA0006', 'T1003 T1040 T1110 T1111 T1187 T1212 T1528 T1539 T1552 T1555 T1557 T1558 T1606 T1621'],
  discovery: ['TA0007', 'T1007 T1010 T1012 T1016 T1018 T1033 T1046 T1049 T1057 T1069 T1082 T1083 T1087 T1120 T1124 T1135 T1201 T1217 T1482 T1518 T1526 T1580 T1613 T1614 T1615'],
  'lateral-movement': ['TA0008', 'T1021 T1072 T1080 T1210 T1534 T1563 T1570'],
  collection: ['TA0009', 'T1005 T1025 T1039 T1056 T1074 T1113 T1114 T1115 T1119 T1123 T1125 T1185 T1213 T1530 T1560 T1602'],
  'command-and-control': ['TA0011', 'T1001 T1008 T1071 T1090 T1092 T1095 T1102 T1104 T1105 T1132 T1205 T1219 T1568 T1571 T1572 T1573'],
  exfiltration: ['TA0010', 'T1011 T1020 T1029 T1030 T1041 T1048 T1052 T1537 T1567'],
  impact: ['TA0040', 'T1485 T1486 T1489 T1490 T1491 T1495 T1496 T1498 T1499 T1529 T1531 T1561 T1565'],
};
const TACTIC_OF = new Map(Object.entries(TACTICS).flatMap(([tactic, [, ids]]) => ids.split(' ').map(id => [id, tactic])));
const titleCase = s => s.split('-').map(w => w === 'and' ? w : w[0].toUpperCase() + w.slice(1)).join(' ');
export function tacticOf(technique) {
  const tactic = TACTIC_OF.get(String(technique).toUpperCase().split('.')[0]);
  return tactic ? {tactic: titleCase(tactic), tacticId: TACTICS[tactic][0]} : {tactic: null, tacticId: null};
}

const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g;
const DOMAIN = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|onion|co|uk|de|cloud|app|dev|site|online|me|tk)\b/gi;
const HASH = /\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi;
const USER = /(?:\buser(?:name)?\s*[:=]\s*|\bfor (?:invalid )?user\s+|\baccount\s*[:=]\s*)([A-Za-z0-9._@\\-]{2,64})/gi;
const NOT_USER = new Set(['the', 'a', 'an', 'this', 'that', 'invalid', 'user', 'from', 'unknown', 'root@', 'on', 'of', 'is', 'was']);
// Recommendation targets compare on the bare name: "User Account jdoe", "account jdoe" and "jdoe" are one target.
export function targetKey(target) {
  return String(target).toLowerCase().replace(/^["'`]+|["'`.]+$/g, '').trim()
    .replace(/^(?:(?:the|user|account|host|endpoint|workstation|server|ip|address|domain|file|process)\s+)+/, '').trim();
}
export const VULN = /\bCVE-\d{4}-\d{4,7}\b|vulnerab/i;
const SECRET_PATTERNS = [
  [/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [redacted]'],
  [/\b((?:pass(?:word)?|passwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?key)\s*[:=]\s*)("?)[^\s"',;]+\2/gi, '$1$2[redacted]$2'],
  [/\b(?:sk[-_]|gh[pous]_|github_pat_|glpat-|xox[baprs]-|AKIA)[A-Za-z0-9_-]{12,}/g, '[redacted]'],
  [/(https?:\/\/)[^:\s/@]+:[^@\s/]+@/gi, '$1[redacted]@'],
];
export function scrub(value, max = 800) {
  let out = typeof value === 'string' ? value : '';
  for (const [pattern, replacement] of SECRET_PATTERNS) out = out.replace(pattern, replacement);
  // Models sometimes double-escape Windows paths (C:\\Windows). Collapse inside a path; keep UNC prefixes (\\server).
  out = out.replace(/(?<=[^\s\\])\\{2,}/g, '\\');
  return out.trim().slice(0, max);
}
const iso = s => Number.isInteger(s) ? new Date(s * 1000).toISOString() : null;
const uniq = list => [...new Set(list)];

function indicatorsOf(texts) {
  const found = [];
  for (const t of texts) {
    found.push(...(t.match(IPV4) ?? []), ...(t.match(HASH) ?? []).map(h => h.toLowerCase()));
    found.push(...(t.match(DOMAIN) ?? []).map(d => d.toLowerCase()).filter(d => !/\.(exe|dll|ps1|bat|cmd|vbs|scr|msi)$/.test(d)));
  }
  return uniq(found).slice(0, 6);
}
function usersOf(texts, entity) {
  const found = [];
  for (const t of texts) for (const m of t.matchAll(USER)) if (!NOT_USER.has(m[1].toLowerCase()) && !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(m[1])) found.push(m[1]);
  if (/@|^svc_|^admin/i.test(entity ?? '')) found.unshift(entity);
  return uniq(found).slice(0, 2);
}

// Up to 7 context records: 3 historical, 2 threat intelligence, 2 identity.
export function caseContext(db, tenant, c, evidence, now = Math.floor(Date.now() / 1000)) {
  const since = now - 90 * 86400;
  const texts = evidence.filter(e => e.kind !== 'independent_verification').map(e => e.detail ?? '');
  const out = [];
  const add = (id, kind, detail) => out.push({id, kind, detail: scrub(detail, 1000), observed_at: now, context: true});

  const rule = db.prepare('SELECT rule FROM alert_receipts WHERE tenant_id=? AND case_id=? LIMIT 1').get(tenant, c.id)?.rule ?? null;
  const techniques = db.prepare(`SELECT DISTINCT et.technique_id t FROM evidence e JOIN evidence_techniques et ON et.tenant_id=e.tenant_id
    AND et.evidence_id=e.id WHERE e.tenant_id=? AND e.case_id=?`).all(tenant, c.id).map(r => r.t);
  const similar = db.prepare(`SELECT c.id,c.title,c.severity,c.status,c.verdict,c.entity,c.summary,c.created_at,
      (SELECT rule FROM alert_receipts r WHERE r.tenant_id=c.tenant_id AND r.case_id=c.id LIMIT 1) rule,
      EXISTS(SELECT 1 FROM evidence e JOIN evidence_techniques et ON et.tenant_id=e.tenant_id AND et.evidence_id=e.id
        WHERE e.tenant_id=c.tenant_id AND e.case_id=c.id AND et.technique_id IN (SELECT value FROM json_each(?))) shared
    FROM cases c WHERE c.tenant_id=? AND c.id!=? AND c.created_at>=? ORDER BY c.created_at DESC LIMIT 400`)
    .all(JSON.stringify(techniques), tenant, c.id, since)
    .map(r => ({...r, reasons: [r.entity === c.entity && 'same entity', rule && r.rule === rule && 'same detection rule', r.shared && 'shared ATT&CK technique'].filter(Boolean)}))
    .filter(r => r.reasons.length);
  if (similar.length) {
    const fp = similar.filter(r => ['false_positive', 'benign_positive'].includes(r.verdict)).length;
    const open = similar.filter(r => r.status !== 'closed').length;
    similar.slice(0, 3).forEach((r, i) => add('hist:' + r.id, 'context_historical',
      (i === 0 ? `${similar.length} similar case(s) in this tenant in the last 90 days (${fp} closed as false or benign positive, ${open} still open). ` : '') +
      `Similar case ${r.id} (${r.reasons.join(', ')}): "${r.title}" on ${r.entity}, severity ${r.severity}, status ${r.status}, verdict ${r.verdict}, opened ${iso(r.created_at)}. Latest summary: ${(r.summary ?? '').slice(0, 220)}`));
  }

  const indicators = indicatorsOf(texts);
  if (indicators.length) {
    const ingCols = new Set(db.prepare('PRAGMA table_info(ingested_events)').all().map(r => r.name));
    const rawExpr = ingCols.has('raw') && ingCols.has('raw_payload')
      ? "(instr(raw,?)>0 OR instr(raw_payload,?)>0)"
      : ingCols.has('raw') ? 'instr(raw,?)>0'
      : ingCols.has('raw_payload') ? 'instr(raw_payload,?)>0'
      : '0';
    const rawParams = (ind) => ingCols.has('raw') && ingCols.has('raw_payload')
      ? [tenant, since, ind, ind]
      : (ingCols.has('raw') || ingCols.has('raw_payload')) ? [tenant, since, ind] : [tenant, since];
    const lines = indicators.map(ind => {
      const cases = db.prepare(`SELECT DISTINCT e.case_id,c.severity FROM evidence e JOIN cases c ON c.tenant_id=e.tenant_id AND c.id=e.case_id
        WHERE e.tenant_id=? AND e.case_id!=? AND e.observed_at>=? AND instr(e.detail,?)>0 LIMIT 5`).all(tenant, c.id, since, ind);
      const events = ingCols.size
        ? db.prepare(`SELECT count(*) n FROM ingested_events WHERE tenant_id=? AND observed_at>=? AND ${rawExpr}`)
            .get(...rawParams(ind))
        : {n: 0};
      return `${ind}: seen in ${cases.length} other case(s)${cases.length ? ' (' + cases.map(x => x.case_id + ' ' + x.severity).join(', ') + ')' : ''}` +
        `, ${events.n} ingested event(s)`;
    });
    add('intel:sightings:' + c.id, 'context_threat_intel', 'Internal indicator sightings over 90 days (no external feed): ' + lines.join('; ') + '.');
  }

  for (const u of usersOf(texts, c.entity)) {
    const other = db.prepare(`SELECT DISTINCT c.id,c.title,c.severity,c.status FROM cases c WHERE c.tenant_id=? AND c.id!=? AND c.created_at>=?
      AND (c.entity=? COLLATE NOCASE OR EXISTS(SELECT 1 FROM evidence e WHERE e.tenant_id=c.tenant_id AND e.case_id=c.id AND instr(e.detail,?)>0))
      ORDER BY c.created_at DESC LIMIT 4`).all(tenant, c.id, since, u, u);
    add('ident:' + u.toLowerCase(), 'context_identity', `Account ${u} appears in ${other.length} other case(s) in the last 90 days` +
      (other.length ? ': ' + other.map(o => `${o.id} "${o.title}" (${o.severity}, ${o.status})`).join('; ') : '; no other activity recorded for it in this tenant') + '.');
  }
  return out;
}

const SKIP = {
  historical: 'No historical alert data available; section skipped.',
  threat_intel: 'No threat intelligence data available; section skipped.',
  primary_activity: 'No primary activity analysis available; section skipped.',
  vulnerability: 'No vulnerability data available; section skipped.',
  identity: 'No user or identity data available; section skipped.',
  mitre: 'No MITRE ATT&CK data available; section skipped.',
};
const TITLES = {
  historical: 'Historical alert analysis', threat_intel: 'Threat intelligence analysis', primary_activity: 'Primary activity analysis',
  vulnerability: 'Vulnerability analysis', identity: 'User and identity analysis', mitre: 'MITRE ATT&CK analysis',
};
export const ANALYSIS_KEYS = Object.keys(TITLES);
const ASSESSMENTS = ['true_positive', 'false_positive', 'benign_positive', 'inconclusive'];
const conf = v => typeof v === 'number' && v >= 0 && v <= 1 ? Math.round(v * 1000) / 1000 : null;
const str = (v, max) => typeof v === 'string' ? v.trim().slice(0, max) : '';
// Near-identical bullets (successive stages often restate the same finding) collapse into the first one, with
// citations unioned, so a section never repeats itself.
const norm = t => String(t).toLowerCase().replace(/\[[^\]]*\]/g, ' ').replace(/[^a-z0-9.]+/g, ' ').split(' ')
  .map(w => w.replace(/^\.+|\.+$/g, '')).filter(Boolean).join(' ');
function similar(a, b) {
  if (a === b || (a.length > 20 && b.length > 20 && (a.includes(b) || b.includes(a)))) return true;
  const x = new Set(a.split(' ')), y = new Set(b.split(' '));
  const shared = [...x].filter(w => y.has(w)).length;
  return shared / (x.size + y.size - shared || 1) >= 0.8;
}
export function dedupeDetails(details, detailCitations = []) {
  const keep = [];
  details.forEach((text, i) => {
    const n = norm(text), ids = detailCitations[i] ?? [];
    const prior = n ? keep.find(k => similar(k.n, n)) : null;
    if (prior) prior.ids = uniq([...prior.ids, ...ids]);
    else if (n) keep.push({text, n, ids: [...ids]});
  });
  return {details: keep.map(k => k.text), detailCitations: keep.map(k => k.ids), citations: uniq(keep.flatMap(k => k.ids))};
}
const deduped = a => {
  if (a.status !== 'completed') return a;
  const d = dedupeDetails(a.details, a.detailCitations);
  return {...a, ...d, citations: uniq([...(a.citations ?? []), ...d.citations])};
};
const skipped = key => ({key, title: TITLES[key], status: 'skipped', confidence: null, justification: SKIP[key], details: [], citations: [], detailCitations: []});

// Map one stage's model analyses (seq citations) onto stored record IDs, and force "skipped" where the snapshot held
// no data for that dimension, whatever the model claimed.
export function stageAnalyses(raw, records) {
  const has = {
    historical: records.some(r => r.kind === 'context_historical'),
    threat_intel: records.some(r => r.kind === 'context_threat_intel'),
    identity: records.some(r => r.kind === 'context_identity'),
    vulnerability: records.some(r => VULN.test(r.detail ?? '')),
    primary_activity: true, mitre: true,
  };
  const out = [];
  for (const a of Array.isArray(raw) ? raw : []) {
    if (!a || !ANALYSIS_KEYS.includes(a.key) || out.some(x => x.key === a.key)) continue;
    const details = (Array.isArray(a.details) ? a.details : []).map(d => ({
      text: str(d?.text, 400),
      ids: uniq((Array.isArray(d?.recordIds) ? d.recordIds : []).filter(i => Number.isInteger(i) && i >= 1 && i <= records.length).map(i => records[i - 1].id)),
    })).filter(d => d.text && d.ids.length);
    if (!has[a.key] || a.status !== 'completed' || !details.length) { out.push(skipped(a.key)); continue; }
    out.push({key: a.key, title: TITLES[a.key], status: 'completed', confidence: conf(a.confidence), justification: str(a.justification, 700),
      ...dedupeDetails(details.map(d => d.text), details.map(d => d.ids))});
  }
  return out;
}

export function disposition(raw) {
  if (!raw || !ASSESSMENTS.includes(raw.assessment)) return null;
  return {assessment: raw.assessment, confidence: conf(raw.confidence), justification: str(raw.justification, 900)};
}

const ACTION_LABELS = {isolate_host: 'Isolate host', block_indicator: 'Block indicator', reset_credentials: 'Reset credentials for',
  terminate_process: 'Terminate process', collect_forensics: 'Collect forensic evidence from', patch_or_harden: 'Patch or harden',
  investigate: 'Investigate'};
export function actionLabel(action, target) {
  const label = ACTION_LABELS[action] ?? (action.charAt(0).toUpperCase() + action.slice(1).replace(/_/g, ' '));
  return target && target !== 'unspecified' ? label + ' ' + target : label;
}

export const DISCLAIMER = 'This report was generated using AI-assisted analysis and is intended to support analyst decision making. ' +
  'Findings must be reviewed and validated by a security analyst before action. Recommendations are advisory; no remediation or ' +
  'containment action was executed automatically, and an AI assessment never closes a case on its own.';

// Build the structured v2 report from stored records. `canonical` and `targets` come from the engine's dedupe rules.
export function structuredReport(db, tenant, c, outcome, now, {canonical, targets}) {
  const STAGE_ORDER = ['triage', 'deep', 'advanced'];
  const details = new Map(db.prepare('SELECT stage,detail FROM stage_investigations WHERE tenant_id=? AND case_id=?').all(tenant, c.id)
    .map(r => { try { return [r.stage, JSON.parse(r.detail)]; } catch { return [r.stage, {}]; } }));
  const deepestFirst = STAGE_ORDER.filter(s => details.has(s)).reverse().map(s => [s, details.get(s)]);
  const reports = db.prepare("SELECT kind,summary FROM reports WHERE tenant_id=? AND case_id=? AND kind IN ('triage','deep','advanced') ORDER BY created_at,id").all(tenant, c.id);
  const lastSummary = reports.at(-1)?.summary.split('\n')[0] ?? '';
  const evidence = db.prepare('SELECT id,kind,detail,observed_at FROM evidence WHERE tenant_id=? AND case_id=? ORDER BY observed_at,id').all(tenant, c.id);
  const signals = evidence.filter(e => e.kind !== 'independent_verification');
  const receipt = db.prepare('SELECT * FROM alert_receipts WHERE tenant_id=? AND case_id=? ORDER BY observed_at LIMIT 1').get(tenant, c.id);
  const times = [c.created_at, receipt?.observed_at, ...signals.map(e => e.observed_at)].filter(Number.isInteger);
  const firstSeen = Math.min(...times), lastSeen = Math.max(...times);

  const names = new Map(db.prepare('SELECT id,name FROM attack_techniques').all().map(r => [r.id, r.name]));
  const sourceTech = db.prepare(`SELECT et.technique_id t,e.id e FROM evidence e JOIN evidence_techniques et ON et.tenant_id=e.tenant_id
    AND et.evidence_id=e.id WHERE e.tenant_id=? AND e.case_id=? ORDER BY et.technique_id`).all(tenant, c.id);
  const mitre = new Map();
  for (const {t} of sourceTech) if (!mitre.has(t)) mitre.set(t, {technique: t, name: names.get(t) ?? '', ...tacticOf(t), inferred: false});
  for (const [, d] of deepestFirst) {
    const text = [d.technique, ...(d.analyses ?? []).filter(a => a.key === 'mitre' && a.status === 'completed').flatMap(a => a.details)].join(' ');
    for (const t of text.match(/\bT\d{4}(?:\.\d{3})?\b/g) ?? []) if (names.has(t) && !mitre.has(t)) mitre.set(t, {technique: t, name: names.get(t), ...tacticOf(t), inferred: true});
  }

  const analyses = ANALYSIS_KEYS.map(key => deduped((() => {
    const found = deepestFirst.map(([, d]) => (d.analyses ?? []).find(a => a.key === key)).filter(Boolean);
    const done = found.find(a => a.status === 'completed');
    if (done) return {detailCitations: [], ...done, title: TITLES[key]};
    if (key === 'mitre' && sourceTech.length) {
      const byTech = [...mitre.values()].filter(m => !m.inferred);
      return {key, title: TITLES[key], status: 'completed', confidence: null,
        justification: 'Techniques mapped by the source alert; the AI stages did not add a separate ATT&CK assessment.',
        details: byTech.map(m => `${m.technique} - ${m.name}${m.tactic ? ` (${m.tacticId} - ${m.tactic})` : ''}`),
        citations: uniq(sourceTech.map(s => s.e)), detailCitations: byTech.map(m => uniq(sourceTech.filter(s => s.t === m.technique).map(s => s.e)))};
    }
    if (key === 'primary_activity' && reports.length) {
      const lines = reports.at(-1).summary.split('\n');
      const findings = lines.slice(1).filter(l => /^(observation|hypothesis|contradiction) · /.test(l));
      const ids = findings.map(l => (l.match(/\[([^\]]*)\]$/)?.[1] ?? '').split(',').map(s => s.trim()).filter(Boolean));
      return {key, title: TITLES[key], status: 'completed', confidence: null, justification: 'Summarised from the latest AI stage findings.',
        details: [lines[0], ...findings.map(l => l.replace(/^\w+ · /, '').replace(/\s*\[[^\]]*\]$/, ''))].filter(Boolean).slice(0, 6),
        citations: uniq(ids.flat()), detailCitations: [[], ...ids]};
    }
    return skipped(key);
  })()));

  const disp = stage => details.get(stage)?.disposition ?? null;
  const deepest = disp('advanced') ?? disp('deep');
  const pick = key => deepestFirst.map(([, d]) => str(d[key], 2000)).find(Boolean) ?? '';
  const inv = deepestFirst[0]?.[1] ?? {};

  const rawRecs = deepestFirst.flatMap(([, d]) => Array.isArray(d.recommendations) ? d.recommendations : []);
  const PRI = {critical: 0, high: 1, medium: 2, low: 3};
  const recommendations = db.prepare(`SELECT priority,action_type,target,rationale,high_impact_containment FROM defense_recommendations
    WHERE tenant_id=? AND case_id=?`).all(tenant, c.id)
    .sort((a, b) => PRI[a.priority] - PRI[b.priority] || b.high_impact_containment - a.high_impact_containment).slice(0, 10)
    .map(r => {
      const match = rawRecs.find(x => str(x.howTo, 900) && canonical(x.actionType) === r.action_type &&
        targets(x.target).some(t => targetKey(t) === targetKey(r.target)));
      return {action: scrub(actionLabel(r.action_type, r.target), 300), howTo: scrub(str(match?.howTo, 900), 900), justification: scrub(r.rationale, 800),
        priority: r.priority === 'critical' ? 'high' : r.priority, highImpact: Boolean(r.high_impact_containment)};
    });

  const proof = evidence.find(e => e.kind === 'independent_verification');
  return {
    version: 2,
    alert: {id: receipt?.external_id ?? c.id, caseId: c.id, title: c.title, severity: c.severity, status: c.status, source: c.source,
      entity: c.entity, rule: receipt?.rule ?? null, firstSeen: iso(firstSeen), lastSeen: iso(lastSeen),
      ageDays: Math.max(0, Math.floor((now - firstSeen) / 86400)), eventSummary: scrub(signals[0]?.detail ?? c.summary, 800)},
    mitre: [...mitre.values()],
    triage: disp('triage'),
    investigation: deepest,
    findingSummary: pick('findingSummary') || lastSummary || c.summary,
    description: pick('description') || [inv.whatHappened, inv.impact].filter(Boolean).join(' ') || scrub(signals[0]?.detail ?? '', 800),
    analyses,
    recommendations,
    outcome,
    verification: outcome === 'recovery_exhausted' ? {status: 'not_run', summary: 'Automated analysis did not complete, so verification was not attempted.'}
      : proof ? {status: 'verified', summary: proof.detail}
      : {status: 'not_met', summary: 'Independent verification criteria were not met; the case is escalated for analyst review.'},
    disclaimer: DISCLAIMER,
  };
}
