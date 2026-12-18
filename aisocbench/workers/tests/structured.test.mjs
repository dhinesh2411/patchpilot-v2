import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {ingestAlert,openDatabase,step} from '../engine.mjs';
import {caseContext,scrub,tacticOf} from '../report.mjs';

function setup(t) {
  const dir=mkdtempSync(join(tmpdir(),'soc-structured-'));
  const path=join(dir,'w.db');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql','003_research.sql','006_remediation.sql','008_attack_techniques.sql','009_mcp_research.sql','013_ingest_and_chat.sql','015_investigation_reports.sql'])
    migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  migrator.exec("INSERT INTO tenants VALUES ('t','T'),('other','O')");
  migrator.close();
  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});
  return db;
}
const NOW=1_800_000_000;
const alert=(external,entity,detail,time,techniques=['T1003.001'])=>({external,title:'LSASS memory read on '+entity,severity:'critical',
  entity,rule:'cs-credential-dump',time,detail,techniques});

test('context records cover similar cases, indicator sightings and accounts, scoped to the tenant',t=>{
  const db=setup(t);
  ingestAlert(db,{tenant:'t',source:'cs'},alert('old','FIN-WS-042','beacon to 203.0.113.50 for user jdoe',NOW-86400),NOW-86400);
  ingestAlert(db,{tenant:'other',source:'cs'},alert('foreign','FIN-WS-042','beacon to 203.0.113.50 for user jdoe',NOW-3600),NOW-3600);
  const id=ingestAlert(db,{tenant:'t',source:'cs'},alert('new','FIN-WS-042','procdump.exe -ma lsass.exe; User: jdoe; beacon to 203.0.113.50',NOW),NOW);
  const c=db.prepare("SELECT * FROM cases WHERE tenant_id='t' AND id=?").get(id);
  const ev=db.prepare("SELECT * FROM evidence WHERE tenant_id='t' AND case_id=?").all(id);
  const ctx=caseContext(db,'t',c,ev,NOW);
  const kinds=ctx.map(r=>r.kind);
  assert.ok(kinds.includes('context_historical') && kinds.includes('context_threat_intel') && kinds.includes('context_identity'));
  const hist=ctx.find(r=>r.kind==='context_historical');
  assert.match(hist.id,/^hist:/);
  assert.match(hist.detail,/same entity/);
  assert.match(ctx.find(r=>r.kind==='context_threat_intel').detail,/203\.0\.113\.50: seen in 1 other case/);
  assert.equal(ctx.find(r=>r.kind==='context_identity').id,'ident:jdoe');
  assert.ok(ctx.every(r=>!r.detail.includes('foreign')),'other tenants never leak into context');
  assert.ok(ctx.length<=8);
});

test('stages produce a structured v2 report with cited analyses, skipped sections and how-to steps',async t=>{
  const db=setup(t);
  ingestAlert(db,{tenant:'t',source:'cs'},alert('old','FIN-WS-042','beacon to 203.0.113.50',NOW-86400),NOW-86400);
  db.prepare("UPDATE cases SET status='closed',verdict='benign_positive' WHERE tenant_id='t'").run();
  db.prepare("DELETE FROM work").run();
  const id=ingestAlert(db,{tenant:'t',source:'cs'},alert('new','FIN-WS-042','procdump.exe -ma lsass.exe; User: jdoe; beacon to 203.0.113.50 password=hunter2',NOW),NOW);
  const seen=[];
  const analyze=async(role,records)=>{
    seen.push(records.map(r=>r.kind));
    const at=kind=>records.findIndex(r=>r.kind===kind)+1;
    return {summary:role+': LSASS memory was read by procdump on FIN-WS-042.',findings:[{type:'observation',text:'LSASS dumped',recordIds:[1]}],gaps:['No logon telemetry'],
      investigation:{whatHappened:'procdump read LSASS memory',targetedAsset:'FIN-WS-042',technique:'T1003.001 and T1021',impact:'Credential exposure',affectedAssets:[]},
      disposition:{assessment:'true_positive',confidence:role==='triage'?0.83:0.92,justification:role+' justification'},
      findingSummary:role+' finding summary',description:role+' description',
      analyses:[
        {key:'historical',status:'completed',confidence:0.5,justification:'One similar case',details:[{text:'Similar case closed benign',recordIds:[at('context_historical')]},{text:'Uncited claim',recordIds:[]}]},
        {key:'threat_intel',status:'completed',confidence:0.7,justification:'IP seen before',details:[{text:'203.0.113.50 seen in 1 other case',recordIds:[at('context_threat_intel')]}]},
        {key:'primary_activity',status:'completed',confidence:0.85,justification:'Clear dump',details:[{text:'procdump -ma lsass.exe',recordIds:[1]}]},
        {key:'vulnerability',status:'completed',confidence:0.9,justification:'invented',details:[{text:'CVE-made-up',recordIds:[1]}]},
        {key:'identity',status:'completed',confidence:0.6,justification:'jdoe involved',details:[{text:'jdoe has no other cases',recordIds:[at('context_identity')]}]},
        {key:'mitre',status:'completed',confidence:0.95,justification:'Direct mapping',details:[{text:'T1003.001 OS Credential Dumping: LSASS Memory',recordIds:[1]}]},
      ],
      recommendations:[{priority:'critical',category:'containment',actionType:'host isolation',target:'FIN-WS-042',rationale:'Stop credential theft.',
        howTo:'In the EDR console, network-contain FIN-WS-042 and confirm the sensor reports contained.',highImpactContainment:true}],
      usage:{inputTokens:10,outputTokens:20},model:'m'};
  };
  for(let i=0;i<8;i++) await step(db,[],analyze,NOW+i,new AbortController().signal);
  assert.ok(seen[0].includes('context_historical'),'context records reach the model');
  const row=db.prepare("SELECT body,outcome FROM investigation_reports WHERE tenant_id='t' AND case_id=?").get(id);
  assert.equal(row.outcome,'escalated');
  const s=JSON.parse(row.body).structured;
  assert.equal(s.version,2);
  assert.equal(s.alert.id,'new');
  assert.equal(s.alert.rule,'cs-credential-dump');
  assert.doesNotMatch(s.alert.eventSummary,/hunter2/,'secrets are scrubbed from the event summary');
  assert.deepEqual(s.triage,{assessment:'true_positive',confidence:0.83,justification:'triage justification'});
  assert.equal(s.investigation.confidence,0.92,'investigation is the deepest stage');
  assert.equal(s.findingSummary,'advanced finding summary');
  const byKey=Object.fromEntries(s.analyses.map(a=>[a.key,a]));
  assert.deepEqual(s.analyses.map(a=>a.key),['historical','threat_intel','primary_activity','vulnerability','identity','mitre']);
  assert.equal(byKey.historical.status,'completed');
  assert.deepEqual(byKey.historical.details,['Similar case closed benign'],'uncited bullets are dropped');
  assert.ok(byKey.historical.citations[0].startsWith('hist:'));
  assert.equal(byKey.vulnerability.status,'skipped','no vulnerability data in the snapshot, so the model claim is ignored');
  assert.match(byKey.vulnerability.justification,/No vulnerability data available; section skipped/);
  assert.equal(byKey.vulnerability.confidence,null);
  assert.deepEqual(s.mitre.find(m=>m.technique==='T1003.001'),{technique:'T1003.001',name:s.mitre[0].name,tactic:'Credential Access',tacticId:'TA0006',inferred:false});
  assert.ok(s.mitre.some(m=>m.technique==='T1021' && m.inferred),'AI-proposed techniques are marked inferred');
  assert.equal(s.recommendations[0].action,'Isolate host FIN-WS-042');
  assert.equal(s.recommendations[0].priority,'high');
  assert.match(s.recommendations[0].howTo,/network-contain/);
  assert.equal(s.verification.status,'not_met');
  assert.match(s.disclaimer,/AI-assisted/);
  const c=db.prepare("SELECT status,verdict FROM cases WHERE tenant_id='t' AND id=?").get(id);
  assert.deepEqual({...c},{status:'escalated',verdict:'true_positive'},'an unverified AI assessment never closes the case and records its disposition on escalation');
});

test('helpers: tactic lookup and secret scrubbing',()=>{
  assert.deepEqual(tacticOf('T1078.004'),{tactic:'Initial Access',tacticId:'TA0001'});
  assert.deepEqual(tacticOf('T9999'),{tactic:null,tacticId:null});
  assert.equal(tacticOf('T1071').tactic,'Command and Control');
  assert.equal(scrub('Authorization: Bearer abcdefghijklmnop token=xyz123 ok'),'Authorization: Bearer [redacted] token=[redacted] ok');
});

test('near-identical detail bullets collapse into one with citations unioned',async()=>{
  const {dedupeDetails}=await import('../report.mjs');
  const out=dedupeDetails([
    'procdump64.exe dumped LSASS memory on FIN-WS-042.',
    'Procdump64.exe dumped LSASS memory on FIN-WS-042 [e1, e2]',
    'Outbound TLS to 203.0.113.50 followed the dump.',
    'procdump64.exe dumped LSASS memory on FIN-WS-042 shortly after logon',
  ],[['e1'],['e2'],['e3'],['e4']]);
  assert.deepEqual(out.details,['procdump64.exe dumped LSASS memory on FIN-WS-042.','Outbound TLS to 203.0.113.50 followed the dump.']);
  assert.deepEqual(out.detailCitations,[['e1','e2','e4'],['e3']]);
  assert.deepEqual(out.citations,['e1','e2','e4','e3']);
});

test('recommendation targets merge on the bare name and prose words are not accounts',async t=>{
  const {targetKey}=await import('../report.mjs');
  for(const v of ['jdoe','Account jdoe','User Account jdoe','user jdoe.']) assert.equal(targetKey(v),'jdoe');
  assert.equal(targetKey('Host FIN-WS-042'),'fin-ws-042');
  const db=setup(t);
  const id=ingestAlert(db,{tenant:'t',source:'cs'},alert('x','FIN-WS-042','procdump ran; User: jdoe; prevention was disabled for this IOA',NOW),NOW);
  const c=db.prepare("SELECT * FROM cases WHERE tenant_id='t' AND id=?").get(id);
  const ctx=caseContext(db,'t',c,db.prepare("SELECT * FROM evidence WHERE tenant_id='t' AND case_id=?").all(id),NOW);
  assert.deepEqual(ctx.filter(r=>r.kind==='context_identity').map(r=>r.id),['ident:jdoe']);
  const recs=[{priority:'high',actionType:'credential reset',target:'Account jdoe',rationale:'a'},{priority:'high',actionType:'password reset',target:'User Account jdoe',rationale:'b'},
    {priority:'high',actionType:'Reset credentials',target:'jdoe',rationale:'c'}];
  const analyze=async()=>({summary:'s',findings:[{type:'observation',text:'x',recordIds:[1]}],gaps:['g'],recommendations:recs,investigation:null,model:'m'});
  for(let i=0;i<6;i++) await step(db,[],analyze,NOW+i,new AbortController().signal);
  assert.equal(db.prepare("SELECT count(*) n FROM defense_recommendations WHERE tenant_id='t' AND action_type='reset_credentials'").get().n,1);
});
