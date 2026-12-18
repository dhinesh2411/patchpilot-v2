import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {canonicalAction,ingestAlert,openDatabase,step} from '../engine.mjs';

test('canonical action families merge model wording variants',()=>{
  for(const raw of ['host isolation','Network Isolation','network_isolation','Quarantine endpoint']) assert.equal(canonicalAction(raw),'isolate_host');
  for(const raw of ['Firewall Block','network block','network_block','Sinkhole domain']) assert.equal(canonicalAction(raw),'block_indicator');
  for(const raw of ['Account Suspension and Password Reset','credential_revocation','Rotate secrets']) assert.equal(canonicalAction(raw),'reset_credentials');
  assert.equal(canonicalAction('Disable lateral movement paths'),'disable_lateral_movement_paths');
});

test('recommendations from successive stages are deduplicated per action family and target',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'soc-rec-'));
  const path=join(dir,'w.db');
  const migrator=new DatabaseSync(path);
  for(const file of ['001_identity.sql','002_workflow.sql','006_remediation.sql','008_attack_techniques.sql','013_ingest_and_chat.sql','015_investigation_reports.sql'])
    migrator.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  migrator.exec("INSERT INTO tenants VALUES ('t','T')");
  migrator.close();
  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});
  const now=1_800_000_000;
  ingestAlert(db,{tenant:'t',source:'cs'},{external:'a1',title:'LSASS read',severity:'critical',entity:'FIN-WS-042',rule:'r',time:now,
    detail:'procdump.exe -ma lsass.exe on FIN-WS-042',techniques:[]},now);
  const wording={
    triage:[{priority:'high',category:'containment',actionType:'network_isolation',target:'FIN-WS-042',rationale:'Stop spread.'},
      {priority:'high',category:'containment',actionType:'network_block',target:'203.0.113.50',rationale:'Cut C2.'}],
    deep:[{priority:'critical',category:'Containment',actionType:'host isolation',target:'fin-ws-042',rationale:'Stop dumping.',highImpactContainment:true},
      {priority:'high',category:'Network Security',actionType:'Firewall Block',target:'203.0.113.50.',rationale:'Block C2.'},
      {priority:'high',category:'Credential Management',actionType:'Account Suspension and Password Reset',target:'svc_backup and jdoe',rationale:'Rotate.'}],
    advanced:[{priority:'high',category:'containment',actionType:'credential reset',target:'svc_backup',rationale:'Rotate again.'},
      {priority:'medium',category:'investigation',actionType:'log analysis',target:'FIN-FS-001',rationale:'Check SMB logs.'}],
  };
  const analyze=async(role,records)=>({summary:role+' summary',findings:[{type:'observation',text:'seen',recordIds:[1]}],gaps:['g'],
    recommendations:wording[role]??[],investigation:null,usage:{inputTokens:1,outputTokens:1},model:'m'});
  for(let i=0;i<12;i++) await step(db,[],analyze,now+i,new AbortController().signal);
  const rows=db.prepare('SELECT category,priority,action_type,target,high_impact_containment FROM defense_recommendations ORDER BY action_type,target').all()
    .map(r=>({...r}));
  assert.deepEqual(rows.map(r=>r.action_type+' '+r.target),[
    'block_indicator 203.0.113.50','investigate FIN-FS-001','isolate_host FIN-WS-042','reset_credentials jdoe','reset_credentials svc_backup']);
  const isolate=rows.find(r=>r.action_type==='isolate_host');
  assert.equal(isolate.priority,'critical','a later stage escalates priority on the merged row');
  assert.equal(isolate.high_impact_containment,1);
  assert.ok(rows.every(r=>r.category===r.category.toLowerCase()));
  assert.equal(db.prepare("SELECT status FROM cases").get().status,'escalated','AI assessments alone never close the case');
});
