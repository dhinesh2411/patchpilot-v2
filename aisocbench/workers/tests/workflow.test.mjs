import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawn} from 'node:child_process';
import {createServer} from 'node:http';
import {setTimeout as delay} from 'node:timers/promises';
import {mcp} from '../exercise/mcp.mjs';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,readdirSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {ingestAlert,openDatabase,poll,step} from '../engine.mjs';
import {validateSources} from '../source.mjs';
import {realAnalyst} from '../exercise/real-agent.mjs';

async function setup(t,options={}) {
  const now=Math.floor(Date.now()/1000);
  const alert={externalId:'controlled-change-001',entity:options.entity??'test-server',rule:'maintenance',title:'Maintenance restart',
    techniques:options.techniques,detail:'An approved restart was recorded on test-server.',observedAt:now,severity:options.severity??'low'};
  const source=await mcp(fn=>t.after(fn),'read_alerts',()=>({items:[alert],cursor:'checkpoint-1'}));
  const verify=await mcp(fn=>t.after(fn),'read_changes',args=>({...args,observedAt:now,changeId:'CHG-78',status:'authorized_change',...options.proof}));
  const configs=validateSources([{tenant:'a',source:'siem',endpoint:source,tool:'read_alerts',allowClosureFor:['maintenance'],allowFalsePositiveFor:options.falsePositive?['maintenance']:[],
    verify:{source:'change-records',endpoint:verify,tool:'read_changes'}}]);
  const dir=mkdtempSync(join(tmpdir(),'soc-workflow-'));
  const path=join(dir,'test.sqlite');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql','006_remediation.sql','008_attack_techniques.sql','013_ingest_and_chat.sql','015_investigation_reports.sql']) migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  migrator.prepare('INSERT INTO tenants VALUES (?,?)').run('a','QA');
  migrator.close();
  let db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});
  const signal=AbortSignal.timeout(120000);
  const analyze=async ()=>({model:'controlled-fixture',summary:'A restart was recorded.',findings:[{type:'observation',recordIds:[1]}]});
  await poll(db,configs[0],now,signal);
  return {dir,alert,get db(){return db;},configs,now,signal,analyze,restart(){db.close();db=openDatabase(path);}};
}
test('MCP intake, restart, deduplication, independent verification and cited closure',async t=>{
  const x=await setup(t);
  const analyze=process.env.REHEARSAL_MODEL?await realAnalyst(fn=>t.after(fn)):x.analyze;
  await step(x.db,x.configs,analyze,x.now,x.signal);
  assert.equal(x.db.prepare('SELECT stage FROM work').get().stage,'verify');
  x.restart();
  await poll(x.db,x.configs[0],x.now+61,x.signal);
  await step(x.db,x.configs,analyze,x.now+62,x.signal);
  assert.equal(x.db.prepare('SELECT COUNT(*) AS n FROM cases').get().n,1);
  assert.equal(x.db.prepare('SELECT verdict FROM cases').get().verdict,'benign_positive');
  assert.equal(x.db.prepare("SELECT status FROM cases").get().status,'closed');
  const final=x.db.prepare("SELECT * FROM reports WHERE kind='final'").get();
  assert.equal(JSON.parse(final.evidence_ids).length,2);
  assert.equal(x.db.prepare('SELECT cursor FROM collector_state').get().cursor,'checkpoint-1');
  assert.equal(x.db.prepare('SELECT COUNT(*) AS n FROM work').get().n,0);
});
test('independent verifier with mismatched entity cannot close a case',async t=>{
  const x=await setup(t,{proof:{entity:'somebody-else'}});
  await step(x.db,x.configs,x.analyze,x.now,x.signal);
  await step(x.db,x.configs,x.analyze,x.now+1,x.signal);
  assert.equal(x.db.prepare('SELECT status FROM cases').get().status,'escalated');
});
test('critical cases checkpoint L2 and L3 then escalate',async t=>{
  const x=await setup(t,{severity:'critical'});
  for(let i=0;i<4;i++) await step(x.db,x.configs,x.analyze,x.now+i,x.signal);
  assert.deepEqual(x.db.prepare('SELECT kind FROM reports ORDER BY created_at').all().map(x=>x.kind),['triage','deep','advanced','escalation','investigation']);
  assert.equal(x.db.prepare('SELECT status FROM cases').get().status,'escalated');
});
test('SOC_AUTONOMOUS_RESOLUTION=true closes cases autonomously without manual escalation',async t=>{
  const prev=process.env.SOC_AUTONOMOUS_RESOLUTION;
  process.env.SOC_AUTONOMOUS_RESOLUTION='true';
  t.after(()=>{ if(prev===undefined) delete process.env.SOC_AUTONOMOUS_RESOLUTION; else process.env.SOC_AUTONOMOUS_RESOLUTION=prev; });
  const x=await setup(t,{severity:'critical'});
  for(let i=0;i<4;i++) await step(x.db,x.configs,x.analyze,x.now+i,x.signal);
  assert.deepEqual(x.db.prepare('SELECT kind FROM reports ORDER BY created_at').all().map(x=>x.kind),['triage','deep','advanced','final','investigation']);
  assert.equal(x.db.prepare('SELECT status FROM cases').get().status,'closed');
  assert.equal(x.db.prepare('SELECT count(*) AS n FROM events WHERE kind=\'case_closed\'').get().n,1);
});
test('fabricated model citations exhaust the bounded retry budget without producing a report',async t=>{
  const x=await setup(t);
  for(let i=0;i<5;i++) await step(x.db,x.configs,async()=>({summary:'fabricated',findings:[{type:'observation',recordIds:[77]}]}),x.now+60*i,x.signal);
  assert.equal(x.db.prepare('SELECT stage FROM work').get().stage,'dead');
  assert.deepEqual(x.db.prepare('SELECT kind FROM reports').all().map(r=>r.kind),['investigation']);
  const full=JSON.parse(x.db.prepare("SELECT body FROM investigation_reports WHERE outcome='recovery_exhausted'").get().body);
  assert.deepEqual(full.stages,[]);
  assert.equal(full.investigation,null);
});

test('recurring alerts cross-link case history while keeping verification scoped to each occurrence',async t=>{
  const x=await setup(t);
  x.alert.externalId='new-occurrence';
  await poll(x.db,x.configs[0],x.now+61,x.signal);
  assert.equal(x.db.prepare("SELECT count(*) AS n FROM cases").get().n,2);
  assert.equal(x.db.prepare("SELECT count(*) AS n FROM events WHERE kind='related_case'").get().n,2);
});

test('verification without the triggering source alert identifier cannot close a case', async t => {
  const x = await setup(t, {proof: {externalId: undefined}});
  await step(x.db, x.configs, x.analyze, x.now, x.signal);
  await step(x.db, x.configs, x.analyze, x.now + 1, x.signal);
  assert.equal(x.db.prepare('SELECT status FROM cases').get().status, 'escalated');
});

test('only known source technique IDs are persisted on their originating evidence',async t=>{
  const x=await setup(t,{techniques:['t1078',' T1078 ','T1078.004','T9999','TA0001','T1003.001 example','<svg>',null]});
  await poll(x.db,x.configs[0],x.now+61,x.signal);
  const rows=x.db.prepare(`SELECT t.id,t.url,e.source,e.case_id FROM evidence_techniques et
    JOIN attack_techniques t ON t.id=et.technique_id
    JOIN evidence e ON e.tenant_id=et.tenant_id AND e.id=et.evidence_id ORDER BY t.id`).all();
  assert.deepEqual(rows.map(row=>row.id),['T1078','T1078.004']);
  assert.equal(rows[1].url,'https://attack.mitre.org/techniques/T1078/004');
  assert.ok(rows.every(row=>row.source==='siem' && row.case_id===rows[0].case_id));
});

test('closing a verified detection error requires an explicit rule-level permission',async t=>{
  for(const permitted of [false,true]) {
    const x=await setup(t,{falsePositive:permitted,proof:{status:'detection_error',reviewId:'REV-1'}});
    await step(x.db,x.configs,x.analyze,x.now,x.signal);
    await step(x.db,x.configs,x.analyze,x.now+1,x.signal);
    assert.equal(x.db.prepare('SELECT verdict FROM cases').get().verdict,permitted?'false_positive':'inconclusive');
  }
});

test('a fresh severe recurrence reopens a closed decision once and preserves its evidence', async t => {
  const x=await setup(t);
  await step(x.db,x.configs,x.analyze,x.now,x.signal);
  await step(x.db,x.configs,x.analyze,x.now+1,x.signal);
  const original=x.db.prepare("SELECT id FROM cases WHERE status='closed'").get().id;
  x.alert.externalId='recurring-high';
  x.alert.observedAt=x.now+55;
  x.alert.severity='high';
  await poll(x.db,x.configs[0],x.now+61,x.signal);
  await poll(x.db,x.configs[0],x.now+122,x.signal);
  const previous=x.db.prepare('SELECT * FROM cases WHERE id=?').get(original);
  assert.equal(previous.status,'escalated');
  assert.equal(previous.closed_at,null);
  assert.equal(previous.verdict,'inconclusive');
  assert.equal(x.db.prepare("SELECT COUNT(*) n FROM events WHERE case_id=? AND kind='case_reopened'").get(original).n,1);
  assert.equal(x.db.prepare("SELECT COUNT(*) n FROM reports WHERE case_id=? AND kind='final'").get(original).n,1);
  assert.equal(x.db.prepare('SELECT count(*) n FROM work WHERE case_id!=?').get(original).n,1);
});

test('HTTP poller ingests normalized logs and remains recommendations-only without explicit policy', async t => {
  const now=Math.floor(Date.now()/1000);
  const server=createServer((req,res)=>{
    if(req.headers.authorization!=='Bearer http-ingest-secret') {
      res.writeHead(401).end('unauthorized');
      return;
    }
    const url=new URL(req.url,'http://127.0.0.1');
    const cursor=url.searchParams.get('cursor');
    const events=cursor ? [] : [{
      id:'http-auth-99',
      source_type:'auth',
      timestamp:now-5,
      level:'fatal',
      user:'target@example.test',
      event_type:'credential_stuffing',
      detail:'Authorization Bearer secretToken123456 on login',
      mitre_techniques:['T1110'],
    }];
    res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({events,nextCursor:'http-cur-1'}));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>server.close());
  const {port}=server.address();

  const configs=validateSources([{
    type:'http',
    tenant:'a',
    source:'http-ingest',
    endpoint:`http://127.0.0.1:${port}/ingest`,
    token:'http-ingest-secret',
  }]);
  const dir=mkdtempSync(join(tmpdir(),'soc-http-workflow-'));
  const path=join(dir,'test.sqlite');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql','006_remediation.sql','008_attack_techniques.sql','013_ingest_and_chat.sql','015_investigation_reports.sql']) migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  migrator.prepare('INSERT INTO tenants VALUES (?,?)').run('a','QA');
  migrator.prepare('INSERT INTO users VALUES (?,?,?,?,?,1)').run('u-target','a','target@example.test','viewer','fixture');
  migrator.prepare("INSERT INTO sessions VALUES ('sess-keep','u-target',1,2,9999999999)").run();
  migrator.close();
  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});

  const signal=AbortSignal.timeout(10000);
  await poll(db,configs[0],now,signal);
  await poll(db,configs[0],now+61,signal);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM cases').get().n,1);
  assert.equal(db.prepare('SELECT cursor FROM collector_state').get().cursor,'http-cur-1');
  assert.match(db.prepare("SELECT message FROM events WHERE kind='alert_received'").get().message,/Read http_poll from http-ingest/);

  const analyze=async ()=>({model:'controlled-fixture',summary:'Recommend blocking IP and rotating credentials.',findings:[{type:'observation',recordIds:[1]}]});
  for(let i=0;i<4;i++) await step(db,configs,analyze,now+62+i,signal);
  assert.equal(db.prepare('SELECT status FROM cases').get().status,'escalated');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM session_remediations').get().n,0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM sessions').get().n,1);
});

test('main.mjs starts with SOC_INGEST_POLL_URL, ingests into SOC_DB, and shuts down cleanly', async t => {
  const now=Math.floor(Date.now()/1000);
  let polled=0;
  const ingest=createServer((req,res)=>{
    if(req.headers.authorization!=='Bearer live-poll-secret') {
      res.writeHead(401).end();
      return;
    }
    polled++;
    const events=polled===1 ? [{
      id:'live-1',
      source_type:'firewall',
      timestamp:now-2,
      level:'warning',
      src_ip:'203.0.113.44',
      action:'port_scan',
    }] : [];
    res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({events,cursor:'live-c1'}));
  });
  const agent=createServer((req,res)=>{
    res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({
      summary:'Recommend blocking scanner IP.',
      findings:[{type:'observation',recordIds:[1]}],
    }));
  });
  await Promise.all([
    new Promise(r=>ingest.listen(0,'127.0.0.1',r)),
    new Promise(r=>agent.listen(0,'127.0.0.1',r)),
  ]);
  t.after(()=>{ingest.close();agent.close();});

  const dir=mkdtempSync(join(tmpdir(),'soc-main-live-'));
  const dbPath=join(dir,'live.sqlite');
  const migrator=new DatabaseSync(dbPath);
  const migDir=new URL('../../backend/app/migrations/',import.meta.url);
  for(const file of readdirSync(migDir).filter(f=>f.endsWith('.sql')).sort()) {
    migrator.exec(readFileSync(new URL(file,migDir),'utf8'));
  }
  migrator.prepare('INSERT INTO tenants VALUES (?,?)').run('default','Default');
  migrator.close();
  t.after(()=>rmSync(dir,{recursive:true,force:true}));

  const healthPort=41750+(process.pid%1000);
  const child=spawn(process.execPath,[new URL('../main.mjs',import.meta.url).pathname.replace(/^\/([A-Za-z]:)/,'$1')],{
    env:{
      ...process.env,
      SOC_DB:dbPath,
      SOC_AGENT_ORIGIN:`http://127.0.0.1:${agent.address().port}`,
      SOC_AGENT_TOKEN:'agent-test-token',
      SOC_AI_MODEL:'test-model',
      SOC_WORKER_HEALTH_PORT:String(healthPort),
      SOC_INGEST_POLL_URL:`http://127.0.0.1:${ingest.address().port}/events`,
      SOC_INGEST_POLL_TOKEN:'live-poll-secret',
    },
    stdio:'ignore',
  });
  t.after(()=>{if(child.exitCode===null) child.kill('SIGTERM');});

  let healthRes;
  for(let i=0;i<30;i++) {
    try {
      healthRes=await fetch(`http://127.0.0.1:${healthPort}/health`);
      if(healthRes.ok && polled>=1) break;
    } catch {}
    await delay(100);
  }
  assert.equal(healthRes?.status,200);
  assert.deepEqual(await healthRes.json(),{status:'available',sources:1});

  const exit=new Promise(resolve=>child.once('exit',code=>resolve(code)));
  child.kill('SIGTERM');
  await exit;

  const checkDb=new DatabaseSync(dbPath);
  try {
    assert.equal(checkDb.prepare('SELECT COUNT(*) n FROM cases').get().n,1);
    assert.equal(checkDb.prepare('SELECT COUNT(*) n FROM session_remediations').get().n,0);
  } finally {
    checkDb.close();
  }
});

test('push-ingested case without alert_receipts progresses triage -> verify -> escalated without source binding', async t => {
  const now=Math.floor(Date.now()/1000);
  const dir=mkdtempSync(join(tmpdir(),'soc-push-workflow-'));
  const path=join(dir,'test.sqlite');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql','006_remediation.sql','008_attack_techniques.sql','013_ingest_and_chat.sql','015_investigation_reports.sql']) migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  migrator.prepare('INSERT INTO tenants VALUES (?,?)').run('a','QA');
  migrator.close();
  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});

  db.prepare('INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)').run('a','push-case-1','Push-ingested alert','low','queued','inconclusive','Auto-promoted from webhook telemetry','web-1','push-webhook',now,now);
  db.prepare('INSERT INTO evidence VALUES (?,?,?,?,?,?,?)').run('a','ev-push-1','push-case-1','push-webhook','webhook','Login from unusual ASN.',now);
  db.prepare('INSERT INTO work (tenant_id,case_id,stage,due) VALUES (?,?,?,?)').run('a','push-case-1','triage',now);

  const signal=AbortSignal.timeout(10000);
  const analyze=async ()=>({model:'controlled-fixture',summary:'Investigated push-ingested alert.',findings:[{type:'observation',recordIds:[1]}]});
  await step(db,[],analyze,now,signal);
  assert.equal(db.prepare('SELECT stage FROM work').get().stage,'verify');
  await step(db,[],analyze,now+1,signal);
  assert.equal(db.prepare('SELECT status FROM cases').get().status,'escalated');
  assert.equal(db.prepare('SELECT verdict FROM cases').get().verdict,'inconclusive');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM work').get().n,0);
  assert.deepEqual(db.prepare('SELECT kind FROM reports ORDER BY created_at').all().map(r=>r.kind),['triage','escalation','investigation']);
});

test('critical push-ingested case progresses triage -> deep -> advanced -> verify -> escalated without source binding', async t => {
  const now=Math.floor(Date.now()/1000);
  const dir=mkdtempSync(join(tmpdir(),'soc-push-crit-'));
  const path=join(dir,'test.sqlite');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql','006_remediation.sql','008_attack_techniques.sql','013_ingest_and_chat.sql','015_investigation_reports.sql']) migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  migrator.prepare('INSERT INTO tenants VALUES (?,?)').run('a','QA');
  migrator.close();
  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});

  db.prepare('INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)').run('a','push-case-crit','Critical push alert','critical','queued','inconclusive','Auto-promoted from firewall telemetry','fw-1','push-firewall',now,now);
  db.prepare('INSERT INTO evidence VALUES (?,?,?,?,?,?,?)').run('a','ev-push-crit','push-case-crit','push-firewall','firewall','Outbound C2 beacon.',now);
  db.prepare('INSERT INTO work (tenant_id,case_id,stage,due) VALUES (?,?,?,?)').run('a','push-case-crit','triage',now);

  const signal=AbortSignal.timeout(10000);
  const analyze=async ()=>({model:'controlled-fixture',summary:'Investigated critical push alert.',findings:[{type:'observation',recordIds:[1]}]});
  await step(db,[],analyze,now,signal);
  assert.equal(db.prepare('SELECT stage FROM work').get().stage,'deep');
  await step(db,[],analyze,now+1,signal);
  assert.equal(db.prepare('SELECT stage FROM work').get().stage,'advanced');
  await step(db,[],analyze,now+2,signal);
  assert.equal(db.prepare('SELECT stage FROM work').get().stage,'verify');
  await step(db,[],analyze,now+3,signal);
  assert.equal(db.prepare('SELECT status FROM cases').get().status,'escalated');
  assert.equal(db.prepare('SELECT verdict FROM cases').get().verdict,'inconclusive');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM work').get().n,0);
  assert.deepEqual(db.prepare('SELECT kind FROM reports ORDER BY created_at').all().map(r=>r.kind),['triage','deep','advanced','escalation','investigation']);
});

test('poll preserves original poll error when collector_state update hits transient SQLite lock', async t => {
  const now=Math.floor(Date.now()/1000);
  const dir=mkdtempSync(join(tmpdir(),'soc-poll-lock-'));
  const path=join(dir,'test.sqlite');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql']) migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  migrator.prepare('INSERT INTO tenants VALUES (?,?)').run('a','QA');
  migrator.close();
  const db=openDatabase(path);
  db.exec('PRAGMA busy_timeout=0;');
  const blocker=new DatabaseSync(path);
  t.after(()=>{
    try{blocker.exec('ROLLBACK');}catch{}
    blocker.close();
    db.close();
    rmSync(dir,{recursive:true,force:true});
  });

  const server=createServer((req,res)=>{
    blocker.exec('BEGIN IMMEDIATE;');
    res.writeHead(500).end('upstream error');
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(()=>server.close());
  const {port}=server.address();

  const configs=validateSources([{
    type:'http',
    tenant:'a',
    source:'http-lock-test',
    endpoint:`http://127.0.0.1:${port}/ingest`,
  }]);

  await assert.rejects(
    poll(db,configs[0],now,AbortSignal.timeout(5000)),
    /HTTP poll failed: 500/
  );
});

test('strict 4-endpoint scope captures only beh, chaos-game, upg, chaos-game-gitlab alerts and quarantines unrelated hosts',async t=>{
  const prevStrict=process.env.STRICT_APPLICATION_SCOPE;
  const prevQuar=process.env.QUARANTINE_UNMAPPED_ALERTS;
  process.env.STRICT_APPLICATION_SCOPE='true';
  process.env.QUARANTINE_UNMAPPED_ALERTS='true';
  t.after(()=>{
    if(prevStrict===undefined) delete process.env.STRICT_APPLICATION_SCOPE; else process.env.STRICT_APPLICATION_SCOPE=prevStrict;
    if(prevQuar===undefined) delete process.env.QUARANTINE_UNMAPPED_ALERTS; else process.env.QUARANTINE_UNMAPPED_ALERTS=prevQuar;
  });

  const now=Math.floor(Date.now()/1000);
  const dir=mkdtempSync(join(tmpdir(),'soc-scope-4ep-'));
  const path=join(dir,'test.sqlite');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql','006_remediation.sql','008_attack_techniques.sql','013_ingest_and_chat.sql','015_investigation_reports.sql','019_application_registry.sql','023_case_application_id.sql']) {
    migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  }
  migrator.prepare('INSERT OR IGNORE INTO tenants VALUES (?,?)').run('local','Local');
  migrator.prepare(`INSERT OR REPLACE INTO application_assets
    (tenant_id,application_id,name,cloud_provider,criticality,environment,
     authorized_agent_ids,authorized_host_groups,host_identifiers,
     aws_account_ids,azure_subscription_ids,cloud_resource_ids,authorized_log_connectors,created_at,updated_at)
    VALUES
    ('local','beh','BEH from CrowdStrike','multi','critical','production','["aid-beh-01"]','[]','["beh-prod.corp"]','[]','[]','[]','["crowdstrike"]',?,?),
    ('local','chaos-game','Chaos Game','multi','high','production','[]','["hg-chaos-game"]','[]','[]','[]','[]','["chaos-game"]',?,?),
    ('local','upg','UPG','multi','high','production','[]','[]','["upg-api-01"]','[]','[]','[]','["upg"]',?,?),
    ('local','chaos-game-gitlab','GitLab Server for Chaos Game','on-prem','high','production','[]','[]','[]','[]','[]','[]','["gitlab"]',?,?)`
  ).run(now,now,now,now,now,now,now,now);
  migrator.close();

  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});

  const items=[
    {externalId:'cs-beh',entity:'user@corp',hostname:'srv-01',agentId:'aid-beh-01',rule:'r1',title:'BEH alert',detail:'Host: srv-01',observedAt:now,severity:'high',techniques:[]},
    {externalId:'cs-chaos',entity:'node-02',hostname:'node-02',hostGroups:['hg-chaos-game'],rule:'r2',title:'Chaos alert',detail:'Host: node-02',observedAt:now,severity:'medium',techniques:[]},
    {externalId:'cs-upg',entity:'upg-api-01.internal',hostname:'upg-api-01.internal',rule:'r3',title:'UPG alert',detail:'Host: upg-api-01.internal',observedAt:now,severity:'low',techniques:[]},
    {externalId:'cs-gitlab',entity:'chaos-gitlab-01',hostname:'chaos-gitlab-01',rule:'r4',title:'GitLab alert',detail:'Host: chaos-gitlab-01',observedAt:now,severity:'high',techniques:[]},
    {externalId:'cs-unrelated',entity:'dmwcibgmlogs01.tcscds.com',hostname:'dmwcibgmlogs01.tcscds.com',rule:'r5',title:'Unrelated tenant alert',detail:'Host: dmwcibgmlogs01.tcscds.com',observedAt:now,severity:'medium',techniques:[]},
  ];
  const srcUrl=await mcp(fn=>t.after(fn),'read_alerts',()=>({items,cursor:'cur-1'}));
  const [cfg]=validateSources([{tenant:'local',source:'crowdstrike',endpoint:srcUrl,tool:'read_alerts'}]);
  await poll(db,cfg,now,AbortSignal.timeout(15000));

  const captured=db.prepare('SELECT application_id, entity FROM cases WHERE tenant_id=? ORDER BY application_id').all('local');
  assert.deepEqual(
    captured.map(r=>r.application_id),
    ['beh','chaos-game','chaos-game-gitlab','upg'],
  );
  const quarantined=db.prepare('SELECT external_id, raw_entity, raw_hostname, reason FROM alert_quarantine WHERE tenant_id=?').all('local');
  assert.equal(quarantined.length,1);
  assert.equal(quarantined[0].external_id,'cs-unrelated');
  assert.equal(quarantined[0].raw_entity,'dmwcibgmlogs01.tcscds.com');
  assert.equal(quarantined[0].reason,'unmapped_application');
});

test('per-endpoint multi-field wildcard, CIDR, inline prefixes, and MATCH_ALL bifurcate unrelated hostnames cleanly',async t=>{
  const envBackup={};
  const overrides={
    STRICT_APPLICATION_SCOPE:'true',
    QUARANTINE_UNMAPPED_ALERTS:'true',
    ENDPOINT_KEYWORD_FALLBACK:'false',
    BEH_TAGS:'FalconGroupingTags/app:beh*',
    CHAOS_GAME_IPS:'10.20.4.0/24',
    UPG_RULES:'AISOCBENCH-UPG-*',
    CHAOS_GAME_GITLAB_HOSTS:'*.shared.corp',
    CHAOS_GAME_GITLAB_SOURCE_PRODUCTS:'*gitlab*',
    CHAOS_GAME_GITLAB_MATCH_ALL:'true',
  };
  for(const [k,v] of Object.entries(overrides)) {
    envBackup[k]=process.env[k];
    process.env[k]=v;
  }
  t.after(()=>{
    for(const [k,v] of Object.entries(envBackup)) {
      if(v===undefined) delete process.env[k]; else process.env[k]=v;
    }
  });

  const now=Math.floor(Date.now()/1000);
  const dir=mkdtempSync(join(tmpdir(),'soc-wildcard-4ep-'));
  const path=join(dir,'test.sqlite');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql','006_remediation.sql','008_attack_techniques.sql','013_ingest_and_chat.sql','015_investigation_reports.sql','019_application_registry.sql','023_case_application_id.sql']) {
    migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  }
  migrator.prepare('INSERT OR IGNORE INTO tenants VALUES (?,?)').run('local','Local');
  migrator.prepare(`INSERT OR REPLACE INTO application_assets
    (tenant_id,application_id,name,cloud_provider,criticality,environment,
     authorized_agent_ids,authorized_host_groups,host_identifiers,
     aws_account_ids,azure_subscription_ids,cloud_resource_ids,authorized_log_connectors,created_at,updated_at)
    VALUES
    ('local','beh','BEH from CrowdStrike','multi','critical','production','[]','[]','["ip:10.10.1.*"]','[]','[]','[]','["crowdstrike"]',?,?),
    ('local','chaos-game','Chaos Game','multi','high','production','[]','[]','[]','[]','[]','[]','["chaos-game"]',?,?),
    ('local','upg','UPG','multi','high','production','[]','[]','[]','[]','[]','[]','["upg"]',?,?),
    ('local','chaos-game-gitlab','GitLab Server for Chaos Game','on-prem','high','production','[]','[]','[]','[]','[]','[]','["gitlab"]',?,?)`
  ).run(now,now,now,now,now,now,now,now);
  migrator.close();

  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});

  const items=[
    // BEH via sensor tag wildcard (generic hostname)
    {externalId:'w-beh-tag',entity:'vm-prod-01',hostname:'vm-prod-01',tags:['FalconGroupingTags/app:beh-eu'],rule:'r1',title:'Sensor alert',detail:'Host: vm-prod-01',observedAt:now,severity:'high',techniques:[]},
    // BEH via UI inline ip:10.10.1.* wildcard
    {externalId:'w-beh-ip',entity:'vm-prod-02',hostname:'vm-prod-02',ips:['10.10.1.44'],rule:'r1',title:'IP alert',detail:'Host: vm-prod-02',observedAt:now,severity:'medium',techniques:[]},
    // Chaos Game via IPv4 CIDR 10.20.4.0/24
    {externalId:'w-chaos-cidr',entity:'ec2-node-9',hostname:'ec2-node-9',ips:['10.20.4.199'],rule:'r2',title:'CIDR alert',detail:'Host: ec2-node-9',observedAt:now,severity:'medium',techniques:[]},
    // UPG via rule wildcard AISOCBENCH-UPG-*
    {externalId:'w-upg-rule',entity:'app-srv-7',hostname:'app-srv-7',rule:'AISOCBENCH-UPG-T1190-01',title:'SQLi rule',detail:'Host: app-srv-7',observedAt:now,severity:'high',techniques:[]},
    // GitLab via MATCH_ALL=true (host *.shared.corp AND sourceProducts *gitlab*)
    {externalId:'w-git-and',entity:'srv-09.shared.corp',hostname:'srv-09.shared.corp',sourceProducts:['GitLab Enterprise'],rule:'r4',title:'GitLab auth',detail:'Host: srv-09.shared.corp',observedAt:now,severity:'high',techniques:[]},
    // Same *.shared.corp domain WITHOUT gitlab product -> must NOT match GitLab (MATCH_ALL=true) -> quarantined!
    {externalId:'w-shared-miss',entity:'hr-01.shared.corp',hostname:'hr-01.shared.corp',sourceProducts:['Microsoft Windows'],rule:'r5',title:'Windows log',detail:'Host: hr-01.shared.corp',observedAt:now,severity:'low',techniques:[]},
  ];
  const srcUrl=await mcp(fn=>t.after(fn),'read_alerts',()=>({items,cursor:'cur-w'}));
  const [cfg]=validateSources([{tenant:'local',source:'crowdstrike',endpoint:srcUrl,tool:'read_alerts'}]);
  await poll(db,cfg,now,AbortSignal.timeout(15000));

  const rows=db.prepare('SELECT application_id, entity FROM cases WHERE tenant_id=? ORDER BY entity').all('local');
  assert.deepEqual(
    rows.map(r=>[r.entity,r.application_id]),
    [
      ['app-srv-7','upg'],
      ['ec2-node-9','chaos-game'],
      ['srv-09.shared.corp','chaos-game-gitlab'],
      ['vm-prod-01','beh'],
      ['vm-prod-02','beh'],
    ],
  );
  const quar=db.prepare('SELECT external_id FROM alert_quarantine WHERE tenant_id=?').all('local');
  assert.deepEqual(quar.map(q=>q.external_id),['w-shared-miss']);
});
