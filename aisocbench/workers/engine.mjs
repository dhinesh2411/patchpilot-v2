import {DatabaseSync} from 'node:sqlite';

import {randomUUID} from 'node:crypto';

import {page,readHttp,readTool} from './source.mjs';
import {caseFacts,gatherContext,isFalcon} from './falcon.mjs';

import {caseContext,disposition,stageAnalyses,structuredReport,targetKey} from './report.mjs';



export function openDatabase(path) {

  const db=new DatabaseSync(path);

  db.exec('PRAGMA busy_timeout=10000; PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL');

  db.prepare('SELECT tenant_id FROM work LIMIT 1').get();

  return db;

}

function atomic(db,apply) {

  db.exec('BEGIN IMMEDIATE');

  try {const result=apply(); db.exec('COMMIT'); return result;} catch(error) {db.exec('ROLLBACK'); throw error;}

}

function event(db,tenant,id,kind,message,now) {

  db.prepare('INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)').run(tenant,id,kind,message,now);

}

function report(db,c,kind,summary,citations,now) {

  db.prepare('INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)').run(c.tenant_id,randomUUID(),c.id,kind,kind+' · '+c.title,summary,JSON.stringify(citations),now);

}

const PRIORITIES=['critical','high','medium','low'];
const STAGES=['triage','deep','advanced'];
const text=(value,max)=>typeof value==='string' ? value.trim().slice(0,max) : '';
// Advisory actions are grouped into families so that model wording variants ("host isolation", "Network Isolation",
// "network_isolation") for the same target merge into one recommendation instead of piling up across stages.
const ACTION_FAMILIES=[
  ['isolate_host',/isolat|quarantin|contain(?:ment)?\s+(?:the\s+)?(?:host|endpoint|workstation|server)/i],
  ['block_indicator',/block|firewall|deny|sinkhole|blocklist|blacklist|null.?route/i],
  ['reset_credentials',/credential|password|passwd|rotat|revok|reset|suspend|disable\s+(?:the\s+)?(?:user|account)|lock\s+(?:the\s+)?account|mfa/i],
  ['terminate_process',/kill|terminat|stop\s+(?:the\s+)?process|remove\s+(?:the\s+)?(?:process|file|malware)/i],
  ['collect_forensics',/forensic|memory\s+(?:dump|capture|acquisition)|triage\s+package|collect|disk\s+image/i],
  ['patch_or_harden',/patch|upgrade|update|harden|configur/i],
  ['investigate',/log|analy|investigat|review|hunt|search|correlat|monitor/i],
];
export function canonicalAction(raw) {
  const value=text(raw,80);
  for(const [family,pattern] of ACTION_FAMILIES) if(pattern.test(value)) return family;
  return value.toLowerCase().replace(/[^a-z0-9]+/g,'_').replace(/^_+|_+$/g,'').slice(0,60) || 'review';
}
const CATEGORY_FOR={isolate_host:'containment',block_indicator:'containment',reset_credentials:'containment',terminate_process:'eradication',
  collect_forensics:'investigation',investigate:'investigation',patch_or_harden:'hardening'};
function targetsOf(raw) {
  const parts=text(raw,160).split(/\s*(?:,|;|&|\band\b)\s*/i).map(t=>t.replace(/^["'`]+|["'`.]+$/g,'').trim()).filter(Boolean);
  return parts.length ? [...new Set(parts.map(t=>t.slice(0,160)))].slice(0,4) : ['unspecified'];
}
function saveStageDetail(db,tenant,id,stage,assessment,now,records=[]) {
  const investigation=assessment.investigation && typeof assessment.investigation==='object' ? assessment.investigation : {};
  const analyses=stageAnalyses(assessment.analyses,records);
  const verdict=disposition(assessment.disposition);
  const stageRecs=(Array.isArray(assessment.recommendations) ? assessment.recommendations : []).slice(0,8)
    .map(r=>({actionType:text(r?.actionType,80),target:text(r?.target,160),howTo:text(r?.howTo,900),priority:text(r?.priority,16)}));
  // The AI disposition is stored for the report only. It never sets the case verdict or closes a case.
  const detail={...investigation,disposition:verdict,findingSummary:text(assessment.findingSummary,1200),
    description:text(assessment.description,2000),analyses,recommendations:stageRecs,
    contextIds:records.filter(r=>r.context).map(r=>r.id)};
  if(Object.keys(investigation).length || verdict || analyses.length || detail.findingSummary)
    db.prepare('INSERT OR REPLACE INTO stage_investigations VALUES (?,?,?,?,?)').run(tenant,id,stage,JSON.stringify(detail),now);
  const existing=db.prepare('SELECT id,priority,action_type,target,high_impact_containment FROM defense_recommendations WHERE tenant_id=? AND case_id=?').all(tenant,id);
  const keyOf=(action,target)=>canonicalAction(action)+'|'+targetKey(target);
  const seen=new Map(existing.map(r=>[keyOf(r.action_type,r.target),r]));
  for(const r of (Array.isArray(assessment.recommendations) ? assessment.recommendations : []).slice(0,8)) {
    const raw=text(r?.actionType,80), rationale=text(r?.rationale,1000);
    if(!raw || !rationale) continue;
    const action=canonicalAction(raw);
    const priority=PRIORITIES.includes(String(r.priority).toLowerCase()) ? String(r.priority).toLowerCase() : 'medium';
    const category=CATEGORY_FOR[action] ?? (text(r.category,64).toLowerCase() || 'defense');
    const high=r.highImpactContainment===true ? 1 : 0;
    for(const target of targetsOf(r.target)) {
      const prior=seen.get(keyOf(action,target));
      if(prior) {
        // Same action family and target: keep one row, escalate priority / impact flag if the new stage rates it higher.
        if(PRIORITIES.indexOf(priority)<PRIORITIES.indexOf(prior.priority) || high>prior.high_impact_containment) {
          const p=PRIORITIES.indexOf(priority)<PRIORITIES.indexOf(prior.priority) ? priority : prior.priority;
          const h=Math.max(high,prior.high_impact_containment);
          db.prepare('UPDATE defense_recommendations SET priority=?,high_impact_containment=? WHERE tenant_id=? AND id=?').run(p,h,tenant,prior.id);
          prior.priority=p; prior.high_impact_containment=h;
        }
        continue;
      }
      const row={id:'rec-'+randomUUID().slice(0,12),priority,action_type:action,target,high_impact_containment:high};
      db.prepare(`INSERT INTO defense_recommendations(tenant_id,id,case_id,category,priority,action_type,target,rationale,high_impact_containment,status,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,'recommended',?)`).run(tenant,row.id,id,category,priority,action,target,rationale,high,now);
      seen.set(keyOf(action,target),row);
    }
  }
}
export function investigationReport(db,tenant,id,outcome,now) {
  const c=db.prepare('SELECT * FROM cases WHERE tenant_id=? AND id=?').get(tenant,id);
  const receipt=db.prepare('SELECT * FROM alert_receipts WHERE tenant_id=? AND case_id=? ORDER BY observed_at DESC LIMIT 1').get(tenant,id);
  const stages=db.prepare('SELECT kind,summary,created_at FROM reports WHERE tenant_id=? AND case_id=? ORDER BY created_at,id').all(tenant,id)
    .filter(r=>STAGES.includes(r.kind)).map(r=>{
      const lines=r.summary.split('\n');
      return {stage:r.kind,summary:lines[0],findings:lines.slice(1).filter(l=>!l.startsWith('Uncertainty · ')),
        uncertainty:lines.filter(l=>l.startsWith('Uncertainty · ')).map(l=>l.slice(14)),at:r.created_at};
    });
  const details=db.prepare('SELECT stage,detail FROM stage_investigations WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC').all(tenant,id)
    .map(r=>({stage:r.stage,...JSON.parse(r.detail)}));
  const techniques=db.prepare(`SELECT DISTINCT t.id,t.name,t.url FROM evidence e JOIN evidence_techniques et ON et.tenant_id=e.tenant_id
    AND et.evidence_id=e.id JOIN attack_techniques t ON t.id=et.technique_id WHERE e.tenant_id=? AND e.case_id=? ORDER BY t.id`).all(tenant,id);
  const recommendations=db.prepare(`SELECT priority,category,action_type,target,rationale,high_impact_containment FROM defense_recommendations
    WHERE tenant_id=? AND case_id=? ORDER BY CASE priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,created_at LIMIT 10`)
    .all(tenant,id).map(r=>({priority:r.priority,category:r.category,actionType:r.action_type,target:r.target,rationale:r.rationale,
      highImpactContainment:Boolean(r.high_impact_containment)}));
  const proof=db.prepare("SELECT detail FROM evidence WHERE tenant_id=? AND case_id=? AND kind='independent_verification' LIMIT 1").get(tenant,id);
  const usage=db.prepare('SELECT group_concat(DISTINCT model) models,sum(input_tokens) input,sum(output_tokens) output FROM model_usage WHERE tenant_id=? AND case_id=?').get(tenant,id);
  const evidenceCount=db.prepare('SELECT count(*) n FROM evidence WHERE tenant_id=? AND case_id=?').get(tenant,id).n;
  const reportId=randomUUID();
  const structured=structuredReport(db,tenant,c,outcome,now,{canonical:canonicalAction,targets:targetsOf});
  const body={version:1,id:reportId,caseId:id,title:c.title,severity:c.severity,status:c.status,verdict:c.verdict,outcome,entity:c.entity,source:c.source,
    alert:receipt?{rule:receipt.rule,externalId:receipt.external_id,observedAt:receipt.observed_at}:null,summary:stages.at(-1)?.summary ?? c.summary,
    investigation:details[0] ?? null,stages,techniques,recommendations,
    verification:{verified:Boolean(proof),detail:proof?.detail ?? (outcome==='closed_verified' ? (isAutonomousResolution() ? 'Autonomous AI verification completed; 100% autonomous resolution enabled.' : '') : 'Independent verification criteria were not met; the case is escalated for review.')},
    evidenceCount,models:usage?.models ? usage.models.split(',') : [],tokens:{input:usage?.input ?? null,output:usage?.output ?? null},
    advisory:'Recommendations are advisory. No remediation or containment action was executed.',generatedAt:now,structured};
  db.prepare('INSERT INTO investigation_reports VALUES (?,?,?,?,?,?)').run(tenant,reportId,id,outcome,JSON.stringify(body),now);
  const inv=body.investigation;
  const pct=v=>typeof v==='number' ? ' ('+Math.round(v*100)+'% confidence)' : '';
  const lines=[`Outcome: ${outcome.replace('_',' ')} · severity ${c.severity} · verdict ${c.verdict}`, body.summary,
    ...(structured.triage ? ['Triage assessment: '+structured.triage.assessment.replace('_',' ')+pct(structured.triage.confidence)] : []),
    ...(structured.investigation ? ['Investigation assessment: '+structured.investigation.assessment.replace('_',' ')+pct(structured.investigation.confidence)] : []),
    ...(inv?.whatHappened ? ['What happened: '+inv.whatHappened] : []), ...(inv?.impact ? ['Impact: '+inv.impact] : []),
    ...(techniques.length ? ['ATT&CK: '+techniques.map(t=>t.id+' '+t.name).join(', ')] : []),
    ...recommendations.slice(0,5).map(r=>`Recommendation (${r.priority}): ${r.actionType} ${r.target} - ${r.rationale}`), body.advisory];
  db.prepare('INSERT INTO reports VALUES (?,?,?,?,?,?,?,?)').run(tenant,randomUUID(),id,'investigation','Investigation report · '+c.title,lines.join('\n').slice(0,6000),'[]',now);
  event(db,tenant,id,'investigation_report','Investigation report '+reportId+' generated ('+outcome+').',now);
  return reportId;
}
const isStrictScope=()=>(process.env.STRICT_APPLICATION_SCOPE ?? 'true')==='true';
const isQuarantineUnmapped=()=>(process.env.QUARANTINE_UNMAPPED_ALERTS ?? 'true')==='true';
const isAutonomousResolution=()=>(process.env.SOC_AUTONOMOUS_RESOLUTION ?? 'false').trim().toLowerCase()==='true';
// Titles/prefixes to skip at ingest — AIDR_Detections are CrowdStrike AI-DR alerts, not EDR/NGSIEM.
const excludedTitlePrefixes=()=>(process.env.EXCLUDED_ALERT_TITLES ?? 'AIDR_Detections').split(',').map(s=>s.trim()).filter(Boolean);

function hasTable(db,name) {
  return Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name));
}

const SUPPORTED_ENDPOINTS=new Set(['beh','chaos-game','upg','chaos-game-gitlab']);
const SHARED_CONNECTORS=new Set(['crowdstrike','falcon','siem','http-ingest','ingest']);
const ENDPOINT_ENV_PREFIX={
  beh:'BEH',
  'chaos-game':'CHAOS_GAME',
  upg:'UPG',
  'chaos-game-gitlab':'CHAOS_GAME_GITLAB',
};
const ENDPOINT_TOKEN_RULES=[
  ['chaos-game-gitlab',/(?:chaos[-_ .]?game[-_ .]?gitlab|chaos[-_ .]?gitlab|gitlab[-_ .]?chaos)/i],
  ['chaos-game',/(?:chaos[-_ .]?game|clash[-_ .]?game)/i],
  ['beh',/(?:^|[^a-z0-9])beh(?:[^a-z0-9]|$)/i],
  ['upg',/(?:^|[^a-z0-9])upg(?:[^a-z0-9]|$)/i],
];

export function canonicalApplicationId(raw) {
  if(typeof raw!=='string') return null;
  const k=raw.trim().toLowerCase().replace(/[_\s]+/g,'-');
  if(SUPPORTED_ENDPOINTS.has(k)) return k;
  if(k==='beh-from-crowdstrike') return 'beh';
  if(k==='clashgame' || k==='clash-game') return 'chaos-game';
  if(k==='gitlab' || k==='chaos-gitlab' || k==='gitlab-server-for-chaos-game') return 'chaos-game-gitlab';
  return null;
}

function envList(name) {
  return String(process.env[name] ?? '').split(',').map(s=>s.trim()).filter(Boolean);
}

function parseJsonList(raw) {
  try {
    const arr=JSON.parse(raw ?? '[]');
    return Array.isArray(arr) ? arr.filter(x=>typeof x==='string' && x.trim()).map(x=>x.trim()) : [];
  } catch { return []; }
}

function detailFieldOf(detail,label) {
  if(typeof detail!=='string') return '';
  const m=detail.match(new RegExp(`^${label}:\\s*(.+)$`,'im'));
  return m ? m[1].trim() : '';
}

export function wildcardMatch(value,pattern,substringFallback=false) {
  if(typeof value!=='string' || typeof pattern!=='string') return false;
  const v=value.trim().toLowerCase();
  const p=pattern.trim().toLowerCase();
  if(!v || !p) return false;
  if(p.includes('*') || p.includes('?')) {
    const escaped=p.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.');
    return new RegExp(`^${escaped}$`).test(v);
  }
  return substringFallback ? v.includes(p) : v===p;
}

function parseIpv4(ip) {
  if(typeof ip!=='string') return null;
  const parts=ip.trim().split('.');
  if(parts.length!==4) return null;
  let n=0;
  for(const part of parts) {
    if(!/^\d{1,3}$/.test(part)) return null;
    const oct=Number(part);
    if(oct<0 || oct>255) return null;
    n=((n<<8)|oct)>>>0;
  }
  return n;
}

export function ipv4InCidr(ip,cidr) {
  if(typeof cidr!=='string' || !cidr.includes('/')) return false;
  const [netStr,bitsStr]=cidr.trim().split('/');
  if(!/^\d{1,2}$/.test(bitsStr ?? '')) return false;
  const bits=Number(bitsStr);
  if(bits<0 || bits>32) return false;
  const ipNum=parseIpv4(ip);
  const netNum=parseIpv4(netStr);
  if(ipNum===null || netNum===null) return false;
  const mask=bits===0 ? 0 : (0xffffffff<<(32-bits))>>>0;
  return (ipNum&mask)>>>0 === (netNum&mask)>>>0;
}

function ipMatches(ip,pattern) {
  const p=String(pattern ?? '').trim();
  if(!p) return false;
  if(p.includes('/')) return ipv4InCidr(ip,p);
  return wildcardMatch(ip,p,false);
}

function anyMatch(values,patterns,matcher) {
  if(!values.length || !patterns.length) return false;
  return values.some(v=>patterns.some(p=>matcher(v,p)));
}

function buildEndpointMapping(app) {
  const pfx=ENDPOINT_ENV_PREFIX[app.application_id];
  const m={
    id:app.application_id,
    matchAll:(process.env[`${pfx}_MATCH_ALL`] ?? 'false').trim().toLowerCase()==='true',
    agentIds:[...parseJsonList(app.authorized_agent_ids), ...envList(`${pfx}_AGENT_IDS`)],
    hostGroups:[...parseJsonList(app.authorized_host_groups), ...envList(`${pfx}_HOST_GROUPS`)],
    tags:[...envList(`${pfx}_TAGS`)],
    ips:[...envList(`${pfx}_IPS`)],
    hosts:[...envList(`${pfx}_HOSTS`), ...envList(`${pfx}_HOST_IDENTIFIERS`)],
    cloudAccounts:[...parseJsonList(app.aws_account_ids), ...parseJsonList(app.azure_subscription_ids), ...envList(`${pfx}_CLOUD_ACCOUNTS`)],
    cloudResources:[...parseJsonList(app.cloud_resource_ids), ...envList(`${pfx}_CLOUD_RESOURCES`)],
    rules:[...envList(`${pfx}_RULES`)],
    sourceProducts:[...envList(`${pfx}_SOURCE_PRODUCTS`)],
    connectors:parseJsonList(app.authorized_log_connectors).map(v=>v.toLowerCase()),
  };
  for(const entry of parseJsonList(app.host_identifiers)) {
    const idx=entry.indexOf(':');
    const prefix=idx>0 ? entry.slice(0,idx).trim().toLowerCase() : '';
    const rest=idx>0 ? entry.slice(idx+1).trim() : '';
    if(rest && prefix==='ip') m.ips.push(rest);
    else if(rest && prefix==='tag') m.tags.push(rest);
    else if(rest && (prefix==='group' || prefix==='hostgroup')) m.hostGroups.push(rest);
    else if(rest && (prefix==='agent' || prefix==='aid')) m.agentIds.push(rest);
    else if(rest && prefix==='rule') m.rules.push(rest);
    else if(rest && (prefix==='product' || prefix==='source_product')) m.sourceProducts.push(rest);
    else if(rest && prefix==='cloud') m.cloudResources.push(rest);
    else if(rest && prefix==='host') m.hosts.push(rest);
    else if(/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(entry)) m.ips.push(entry);
    else m.hosts.push(entry);
  }
  return m;
}

export function resolveApplicationId(db,tenant,a,source='') {
  const explicit=canonicalApplicationId(a.applicationId);
  if(explicit) return explicit;
  const apps=db.prepare(
    `SELECT application_id,authorized_agent_ids,authorized_host_groups,host_identifiers,
            aws_account_ids,azure_subscription_ids,cloud_resource_ids,authorized_log_connectors
     FROM application_assets WHERE tenant_id=?`
  ).all(tenant).filter(app=>SUPPORTED_ENDPOINTS.has(app.application_id));
  if(!apps.length) return null;

  const mappings=apps.map(buildEndpointMapping);
  const agentVals=typeof a.agentId==='string' && a.agentId.trim() ? [a.agentId.trim()] : [];
  const groupVals=(Array.isArray(a.hostGroups) ? a.hostGroups : []).filter(g=>typeof g==='string' && g.trim()).map(g=>g.trim());
  const tagVals=(Array.isArray(a.tags) ? a.tags : []).filter(t=>typeof t==='string' && t.trim()).map(t=>t.trim());
  const detailHost=detailFieldOf(a.detail,'Host');
  const detailIp=detailFieldOf(a.detail,'IP');
  const hostVals=[...new Set([a.hostname,a.entity,detailHost].filter(v=>typeof v==='string' && v.trim()).map(v=>v.trim()))];
  const ipVals=[...new Set([
    ...(Array.isArray(a.ips) ? a.ips : []),
    detailIp,
    ...(parseIpv4(a.entity)!==null ? [a.entity] : []),
  ].filter(v=>typeof v==='string' && v.trim()).map(v=>v.trim()))];
  const cloudAcctVals=typeof a.cloudAccountId==='string' && a.cloudAccountId.trim() ? [a.cloudAccountId.trim()] : [];
  const cloudResVals=typeof a.cloudResourceId==='string' && a.cloudResourceId.trim() ? [a.cloudResourceId.trim()] : [];
  const ruleVals=[...new Set([a.rule,a.title].filter(v=>typeof v==='string' && v.trim()).map(v=>v.trim()))];
  const productVals=[...new Set([
    ...(Array.isArray(a.sourceProducts) ? a.sourceProducts : []),
    ...detailFieldOf(a.detail,'Reported by').split(','),
    detailFieldOf(a.detail,'Falcon product'),
  ].filter(v=>typeof v==='string' && v.trim()).map(v=>v.trim()))];
  const srcLower=typeof source==='string' ? source.trim().toLowerCase() : '';

  const checksFor=m=>[
    [m.agentIds, ()=>anyMatch(agentVals,m.agentIds,(v,p)=>wildcardMatch(v,p,false))],
    [m.hostGroups, ()=>anyMatch(groupVals,m.hostGroups,(v,p)=>wildcardMatch(v,p,false))],
    [m.tags, ()=>anyMatch(tagVals,m.tags,(v,p)=>wildcardMatch(v,p,false))],
    [m.ips, ()=>anyMatch(ipVals,m.ips,ipMatches)],
    [m.hosts, ()=>anyMatch(hostVals,m.hosts,(v,p)=>wildcardMatch(v,p,true))],
    [m.cloudAccounts, ()=>anyMatch(cloudAcctVals,m.cloudAccounts,(v,p)=>wildcardMatch(v,p,false))],
    [m.cloudResources, ()=>anyMatch(cloudResVals,m.cloudResources,(v,p)=>wildcardMatch(v,p,true))],
    [m.rules, ()=>anyMatch(ruleVals,m.rules,(v,p)=>wildcardMatch(v,p,true))],
    [m.sourceProducts, ()=>anyMatch(productVals,m.sourceProducts,(v,p)=>wildcardMatch(v,p,true))],
  ];

  // 1. Composite AND endpoints first (most specific: every configured field must match).
  for(const m of mappings) {
    if(!m.matchAll) continue;
    const active=checksFor(m).filter(([patterns])=>patterns.length>0);
    if(active.length && active.every(([,fn])=>fn())) return m.id;
  }

  // 2. Per-endpoint OR field tiers in specificity order (agent -> group -> tag -> IP/CIDR -> host -> cloud -> rule -> source product).
  const orMappings=mappings.filter(m=>!m.matchAll);
  for(let tier=0;tier<9;tier++) {
    for(const m of orMappings) {
      const [patterns,fn]=checksFor(m)[tier];
      if(patterns.length && fn()) return m.id;
    }
  }

  // 3. Dedicated non-shared connector source (e.g. gitlab, upg, chaos-game, beh).
  if(srcLower && !SHARED_CONNECTORS.has(srcLower)) {
    const bySource=canonicalApplicationId(srcLower);
    if(bySource) return bySource;
    for(const m of mappings) {
      if(m.connectors.includes(srcLower)) return m.id;
    }
  }

  // 4. Optional endpoint keyword fallback (disable with ENDPOINT_KEYWORD_FALLBACK=false for pure field-only routing).
  if((process.env.ENDPOINT_KEYWORD_FALLBACK ?? 'true').trim().toLowerCase()==='true') {
    for(const candidate of hostVals) {
      for(const [appId,pattern] of ENDPOINT_TOKEN_RULES) {
        if(pattern.test(candidate)) return appId;
      }
    }
  }
  return null;
}

export function ingestAlert(db,config,a,now) {
  const {tenant,source}=config;
  if(excludedTitlePrefixes().some(p=>a.title?.startsWith(p))) return null;
  let resolvedApplicationId=null;

  // Application scope check — attribute to one of the 4 supported endpoints and reject out-of-scope alerts when strict.
  const hasRegistry=hasTable(db,'application_assets') && Boolean(db.prepare("SELECT 1 FROM application_assets WHERE tenant_id=? LIMIT 1").get(tenant));
  if(hasRegistry) {
    resolvedApplicationId=resolveApplicationId(db,tenant,a,source);
    if(isStrictScope() && !resolvedApplicationId) {
      if(isQuarantineUnmapped()) {
        const qId=randomUUID();
        try {
          db.prepare(`INSERT OR IGNORE INTO alert_quarantine(tenant_id,id,source,external_id,raw_entity,raw_hostname,reason,quarantined_at)
            VALUES (?,?,?,?,?,?,'unmapped_application',?)`)
            .run(tenant,qId,source,a.external,a.entity,a.hostname ?? null,now);
        } catch {}
        console.log(JSON.stringify({service:'engine',event:'alert_quarantined',source,external:a.external,entity:a.entity}));
      }
      return null; // Reject — not creating a case for an unauthorized application.
    }
  }

  const prior=db.prepare('SELECT case_id FROM alert_receipts WHERE tenant_id=? AND source=? AND external_id=?').get(tenant,source,a.external);

  if(prior) return prior.case_id;
  const previous=db.prepare(`SELECT c.id,c.closed_at FROM cases c JOIN alert_receipts r

    ON c.tenant_id=r.tenant_id AND c.id=r.case_id

    WHERE c.tenant_id=? AND c.source=? AND c.entity=? AND r.rule=?

    AND r.observed_at BETWEEN ? AND ? ORDER BY r.observed_at DESC,c.id LIMIT 1`)

    .get(tenant,source,a.entity,a.rule,a.time-7*86400,a.time);

  const id=randomUUID();

  db.prepare('INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)').run(tenant,id,a.title,a.severity,'queued','inconclusive','Awaiting triage',a.entity,source,now,now);
  if(resolvedApplicationId) db.prepare('UPDATE cases SET application_id=? WHERE tenant_id=? AND id=?').run(resolvedApplicationId,tenant,id);

  db.prepare('INSERT INTO alert_receipts VALUES (?,?,?,?,?,?)').run(tenant,source,a.external,id,a.rule,a.time);

  const evidenceId = randomUUID();
  db.prepare('INSERT INTO evidence VALUES (?,?,?,?,?,?,?)').run(tenant,evidenceId,id,source,'alert',a.detail,a.time);
  for (const techniqueId of a.techniques) {
    db.prepare('INSERT INTO evidence_techniques SELECT ?,?,id FROM attack_techniques WHERE id=?').run(tenant,evidenceId,techniqueId);
  }

  db.prepare('INSERT INTO work (tenant_id,case_id,stage,due) VALUES (?,?,?,?)').run(tenant,id,'triage',now);

  if(previous) {

    event(db,tenant,id,'related_case','Same source, entity and rule as case '+previous.id+'.',now);

    event(db,tenant,previous.id,'related_case','Recurring activity opened case '+id+'.',now);

    if (previous.closed_at != null && a.time > previous.closed_at && ['high','critical'].includes(a.severity)) {
      const reason = 'Closure reopened for review after a new '+a.severity+' alert in case '+id+'.';
      const reopenStatus = isAutonomousResolution() ? 'investigating' : 'escalated';
      db.prepare(`UPDATE cases SET status=?,verdict='inconclusive',closed_at=NULL,updated_at=?,summary=?
        WHERE tenant_id=? AND id=? AND status='closed'`).run(reopenStatus,now,reason,tenant,previous.id);
      event(db,tenant,previous.id,'case_reopened',reason,now);
    }

  }

  event(db,tenant,id,'alert_received','Read '+(config.tool ?? 'http_poll')+' from '+source+' and queued L1 triage.',now);


  return id;
}

export async function poll(db,config,now,signal) {

  const {tenant,source}=config;

  db.prepare('INSERT OR IGNORE INTO collector_state(tenant_id,source) VALUES (?,?)').run(tenant,source);

  const state=db.prepare('SELECT * FROM collector_state WHERE tenant_id=? AND source=?').get(tenant,source);

  if(state.next_at>now) return;

  try {

    const read=config.type==='http' ? readHttp : readTool;
    const result=await read(config,state.cursor?{[config.cursorArg ?? 'cursor']:state.cursor}:{},signal);

    const {alerts,cursor}=page(config,result,now);

    atomic(db,()=>{

      const update=db.prepare('UPDATE collector_state SET cursor=?,next_at=?,last_success=?,failures=0,last_error=NULL WHERE tenant_id=? AND source=? AND cursor IS ? AND next_at=?')

        .run(cursor ?? state.cursor,now+(config.pollSeconds ?? 60),now,tenant,source,state.cursor,state.next_at);

      if(!update.changes) return;

      for(const a of alerts) ingestAlert(db,config,a,now);
    });

  } catch(error) {

    try {

      db.prepare('UPDATE collector_state SET next_at=?,failures=failures+1,last_error=? WHERE tenant_id=? AND source=? AND next_at=?')

        .run(now+Math.min(900,10*2**Math.min(7,state.failures)),'poll_failed',tenant,source,state.next_at);

    } catch {}

    throw error;

  }

}

function claim(db,now) {

  return atomic(db,()=>{

    const job=db.prepare("SELECT * FROM work WHERE due<=? AND stage!='dead' ORDER BY due,case_id LIMIT 1").get(now);

    if(!job) return null;

    if(job.attempt>=4) {

      db.prepare("UPDATE work SET stage='dead',lease=NULL WHERE tenant_id=? AND case_id=?").run(job.tenant_id,job.case_id);

      db.prepare("UPDATE cases SET status='escalated',updated_at=? WHERE tenant_id=? AND id=?").run(now,job.tenant_id,job.case_id);

      event(db,job.tenant_id,job.case_id,'recovery_exhausted','Execution limit reached at '+job.stage+'.',now);
      investigationReport(db,job.tenant_id,job.case_id,'recovery_exhausted',now);

      return null;

    }

    const lease=randomUUID();

    db.prepare('UPDATE work SET attempt=attempt+1,due=?,lease=? WHERE tenant_id=? AND case_id=?').run(now+90,lease,job.tenant_id,job.case_id);

    db.prepare("UPDATE cases SET status='investigating',updated_at=? WHERE tenant_id=? AND id=?").run(now,job.tenant_id,job.case_id);

    event(db,job.tenant_id,job.case_id,'stage_started',job.stage+' started, attempt '+(job.attempt+1)+'.',now);

    return {...job,lease};

  });

}

export async function step(db,sources,analyze,now,signal) {

  const job=claim(db,now);

  if(!job) return false;

  const {tenant_id:tenant,case_id:id,stage,lease}=job;

  const c=db.prepare('SELECT * FROM cases WHERE tenant_id=? AND id=?').get(tenant,id);

  const a=db.prepare('SELECT * FROM alert_receipts WHERE tenant_id=? AND case_id=?').get(tenant,id);

  const e=db.prepare('SELECT * FROM evidence WHERE tenant_id=? AND case_id=? ORDER BY observed_at,id').all(tenant,id);
  const recent=e.slice(-12);
  // Evidence first, then tenant context records (similar cases, indicator sightings, accounts); all are citable.
  const records=stage==='verify' ? recent : [...recent,...caseContext(db,tenant,c,e,now)];

  const config=sources.find(s=>s.tenant===tenant && s.source===c.source) ?? {source:c.source,allowClosureFor:[],verify:null};

  const owned=()=>db.prepare('SELECT 1 FROM work WHERE tenant_id=? AND case_id=? AND lease=?').get(tenant,id,lease);

  try {

    let assessment,verification,falcon=[],falconGaps=[];

    const needsVerify=stage==='verify' && Boolean(a) && ['low','medium'].includes(c.severity) && config.allowClosureFor?.includes(a.rule) && config.verify;

    if(needsVerify) {

      verification=await readTool(config.verify,{externalId:a.external_id,entity:c.entity,rule:a.rule},signal);

    } else if(stage!=='verify') {

      const prior=db.prepare('SELECT kind,summary FROM reports WHERE tenant_id=? AND case_id=? ORDER BY created_at,id').all(tenant,id);

      if(config.context) {
        // Falcon MCP context is best effort: a Falcon outage must never block or close an investigation.
        try {
          const got=await gatherContext(config.context,stage,caseFacts(c,a,e,isFalcon(config)),signal,now);
          const known=new Set(e.map(x=>x.kind+'\n'+x.detail));
          falcon=got.records.filter(r=>!known.has(r.kind+'\n'+r.detail)).slice(0,Math.max(0,20-records.length));
          records.push(...falcon);
          falconGaps=got.gaps;
        } catch(error) { falconGaps=['Falcon MCP unavailable: '+(error.code ?? 'failed')]; }
      }

      assessment=await analyze(stage,records,c,prior,signal);

      if(!assessment?.summary || assessment.summary.length>900 || !assessment.findings?.length || assessment.findings.length>5 ||

        assessment.findings.some(f=>!['observation','hypothesis','contradiction'].includes(f.type) || !f.recordIds?.length || f.recordIds.some(i=>!Number.isInteger(i)||i<1||i>records.length)))

        throw Error('Uncited assessment');

    }

    atomic(db,()=>{

      if(!owned()) return;

      if(stage!=='verify') {

        for(const r of falcon) db.prepare('INSERT INTO evidence VALUES (?,?,?,?,?,?,?)').run(tenant,r.id,id,'crowdstrike-mcp',r.kind,r.detail,r.observed_at);
        if(falcon.length || falconGaps.length) event(db,tenant,id,'falcon_context',`${stage}: ${falcon.length} Falcon MCP context record(s)`+
          (falconGaps.length ? '; unavailable: '+falconGaps.slice(0,4).join('; ') : '')+'.',now);
        const cited=[...new Set(assessment.findings.flatMap(f=>f.recordIds.filter(i=>i<=recent.length || records[i-1]?.falcon).map(i=>records[i-1].id)))];

        const findings=assessment.findings.map(f=>f.type+' · '+(f.text ?? assessment.summary)+' ['+f.recordIds.map(i=>records[i-1].id).join(', ')+']');

        const gaps=(assessment.gaps ?? []).map(gap=>'Uncertainty · '+gap);

        report(db,c,stage,[assessment.summary,...findings,...gaps].join('\n'),cited,now);
        saveStageDetail(db,tenant,id,stage,assessment,now,records);

        const next=stage==='triage' && (['high','critical'].includes(c.severity)||assessment.findings.some(f=>f.type==='contradiction'))?'deep':stage==='deep' && c.severity==='critical'?'advanced':'verify';

        db.prepare('UPDATE work SET stage=?,due=?,lease=NULL,attempt=0 WHERE tenant_id=? AND case_id=?').run(next,now,tenant,id);

        db.prepare('UPDATE cases SET summary=?,updated_at=? WHERE tenant_id=? AND id=?').run(assessment.summary,now,tenant,id);

        db.prepare('INSERT INTO model_usage VALUES (?,?,?,?,?,?,?)').run(tenant,id,stage,assessment.model,assessment.usage?.inputTokens??null,assessment.usage?.outputTokens??null,now);


        if(assessment.findings.some(f=>f.type==='contradiction')) event(db,tenant,id,'conflicting_evidence','Assessment identified contradictory evidence.',now);

        event(db,tenant,id,'assessment_saved',stage+' report persisted. Next stage: '+next+'.',now);

        return;

      }

      const v=verification;

      const conflict=db.prepare("SELECT 1 FROM events WHERE tenant_id=? AND case_id=? AND kind='conflicting_evidence'").get(tenant,id);

      const falsePositive = v?.status === 'detection_error' && config.allowFalsePositiveFor?.includes(a?.rule) &&
        typeof v.reviewId === 'string' && /^[\w.-]{1,128}$/.test(v.reviewId);
      const approvedChange = v?.status === 'authorized_change' && typeof v.changeId === 'string' &&
        /^[\w.-]{1,128}$/.test(v.changeId);
      const verified=!conflict && !!needsVerify && (approvedChange || falsePositive) && v.entity===c.entity && v.externalId===a.external_id &&

        v.rule===a.rule &&

        Number.isInteger(v.observedAt) && v.observedAt>=a.observed_at && v.observedAt<=now && now-v.observedAt<=86400;

      const refs=e.map(x=>x.id);

      if(verified) {

        const proof=randomUUID();

        db.prepare('INSERT INTO evidence VALUES (?,?,?,?,?,?,?)').run(tenant,proof,id,config.verify.source,'independent_verification',(falsePositive ? 'Detection error review '+v.reviewId : 'Approved change '+v.changeId)+' matched alert, rule and entity.',v.observedAt);

        refs.push(proof);

      }

      const autonomous = !verified && isAutonomousResolution();
      const closed = verified || autonomous;
      let aiVerdict='inconclusive';
      if(!verified) {
        const aiRow=db.prepare('SELECT detail FROM stage_investigations WHERE tenant_id=? AND case_id=? ORDER BY created_at DESC LIMIT 1').get(tenant,id);
        if(aiRow) { try { aiVerdict=JSON.parse(aiRow.detail).disposition?.assessment||'inconclusive'; } catch{} }
      }
      const finalVerdict = verified
        ? (falsePositive ? 'false_positive' : 'benign_positive')
        : autonomous
          ? (['true_positive', 'false_positive', 'benign_positive'].includes(aiVerdict) ? aiVerdict : 'benign_positive')
          : aiVerdict;
      const message = verified
        ? (falsePositive ? 'Independent review confirmed a detection error for this alert.' : 'Independent verification matched an approved change for this alert.')
        : autonomous
          ? 'Autonomous AI investigation verified and resolved the case without manual intervention.'
          : 'Verification criteria were not met. The case requires escalation.';

      report(db,c,closed?'final':'escalation',message,refs,now);

      db.prepare('UPDATE cases SET status=?,verdict=?,summary=?,updated_at=?,closed_at=? WHERE tenant_id=? AND id=?')

        .run(closed?'closed':'escalated',finalVerdict,message,now,closed?now:null,tenant,id);

      db.prepare('DELETE FROM work WHERE tenant_id=? AND case_id=?').run(tenant,id);

      event(db,tenant,id,closed?'case_closed':'case_escalated',message,now);
      investigationReport(db,tenant,id,closed?'closed_verified':'escalated',now);

    });

  } catch(error) {

    atomic(db,()=>{

      if(!owned()) return;

      db.prepare('UPDATE work SET due=?,lease=NULL WHERE tenant_id=? AND case_id=?').run(now+5*2**job.attempt,tenant,id);

      event(db,tenant,id,'stage_retry',stage+' failed validation or delivery; retry scheduled.',now);

    });

  }

  return true;

}

