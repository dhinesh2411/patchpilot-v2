import assert from 'node:assert/strict';
import {test} from 'node:test';
import {once} from 'node:events';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,readdirSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openDatabase,poll,step} from '../engine.mjs';
import {validateSources} from '../source.mjs';
import {falcon,normalize,server,severity} from '../../integrations/crowdstrike/alerts-mcp.mjs';

const iso=offset=>new Date(Date.now()-offset*1000).toISOString();
const FALCON_ALERTS=[
  {composite_id:'cid123:ind:aaa:111',created_timestamp:iso(3600),severity:90,severity_name:'Critical',product:'epp',
    display_name:'Credential dumping via LSASS memory access',name:'CredentialDumpingLsass',pattern_id:51234,
    description:'A process opened LSASS with read access consistent with credential theft.',tactic:'Credential Access',
    technique:'OS Credential Dumping',technique_id:'T1003.001',cmdline:'procdump.exe -ma lsass.exe out.dmp',filename:'procdump.exe',
    user_name:'jdoe',device:{hostname:'FIN-WS-042',platform_name:'Windows',external_ip:'198.51.100.7'}},
  {composite_id:'cid123:ngsiem:bbb:222',created_timestamp:iso(1800),severity_name:'Medium',product:'ngsiem',
    name:'Impossible travel sign-in',description:'Sign-ins from two countries 9 minutes apart for the same account.',
    technique_id:'T1078',user_name:'jdoe@corp.example'},
];

function fakeFalcon(calls) {
  return async (url,init={})=>{
    calls.push({url:String(url),method:init.method??'GET',auth:init.headers?.authorization});
    const json=body=>new Response(JSON.stringify(body),{status:200,headers:{'content-type':'application/json'}});
    if(String(url).endsWith('/oauth2/token')) return json({access_token:'falcon-test-token',expires_in:1799});
    if(String(url).includes('/alerts/queries/alerts/v2')) {
      const filter=new URL(url).searchParams.get('filter');
      const since=filter.match(/created_timestamp:>='([^']+)'/)[1];
      return json({resources:FALCON_ALERTS.filter(a=>a.created_timestamp>=since).map(a=>a.composite_id)});
    }
    if(String(url).endsWith('/alerts/entities/alerts/v2')) {
      const ids=JSON.parse(init.body).composite_ids;
      return json({resources:FALCON_ALERTS.filter(a=>ids.includes(a.composite_id))});
    }
    return new Response('not found',{status:404});
  };
}

test('severity and field normalization follow Falcon conventions',()=>{
  assert.equal(severity({severity_name:'Informational'}),'low');
  assert.equal(severity({severity:85}),'critical');
  assert.equal(severity({severity:45}),'medium');
  const row=normalize(FALCON_ALERTS[0]);
  assert.equal(row.entity,'FIN-WS-042');
  assert.equal(row.rule,'51234');
  assert.deepEqual(row.techniques,['T1003.001']);
  assert.match(row.detail,/procdump/);
  assert.equal(normalize(FALCON_ALERTS[1]).entity,'jdoe@corp.example');
});

test('CrowdStrike alert flows through the read-only connector, AI investigation and a full report',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'soc-cs-e2e-'));
  const token='connector-test-token-0123456789abcdef';
  writeFileSync(join(dir,'cs.token'),token);
  const calls=[];
  const config={base:'https://api.crowdstrike.com',clientId:'id',clientSecret:'secret',token,lookback:24,filter:''};
  const connector=server(config,falcon(config,fakeFalcon(calls)));
  connector.listen(0,'127.0.0.1');await once(connector,'listening');
  t.after(()=>new Promise(r=>{connector.closeAllConnections();connector.close(r);}));
  const endpoint=`http://127.0.0.1:${connector.address().port}/mcp`;

  const unauthorized=await fetch(endpoint,{method:'POST',body:'{}'});
  assert.equal(unauthorized.status,401);

  const path=join(dir,'e2e.sqlite');
  const migrator=new DatabaseSync(path);
  const migDir=new URL('../../backend/app/migrations/',import.meta.url);
  for(const file of readdirSync(migDir).filter(f=>f.endsWith('.sql')).sort()) migrator.exec(readFileSync(new URL(file,migDir),'utf8'));
  migrator.prepare('INSERT INTO tenants VALUES (?,?)').run('acme','Acme');
  migrator.close();
  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});

  const [source]=validateSources([{tenant:'acme',source:'crowdstrike',endpoint,tool:'crowdstrike_alerts',tokenFile:join(dir,'cs.token')}]);
  const signal=AbortSignal.timeout(60000);
  const now=Math.floor(Date.now()/1000);
  await poll(db,source,now,signal);

  const cases=db.prepare('SELECT id,title,severity,entity,source FROM cases ORDER BY severity').all();
  assert.equal(cases.length,2);
  assert.ok(calls.every(c=>c.url.startsWith('https://api.crowdstrike.com/')));
  assert.ok(calls.filter(c=>!c.url.endsWith('/oauth2/token')).every(c=>c.auth==='Bearer falcon-test-token'));
  assert.ok(!calls.some(c=>/\/(update|actions|delete)|PATCH|DELETE/i.test(c.url+c.method)));
  const critical=cases.find(c=>c.severity==='critical');
  assert.equal(critical.entity,'FIN-WS-042');
  assert.deepEqual(db.prepare("SELECT technique_id FROM evidence_techniques WHERE tenant_id='acme' ORDER BY 1").all().map(r=>r.technique_id),['T1003.001','T1078']);
  assert.equal(db.prepare("SELECT cursor FROM collector_state WHERE source='crowdstrike'").get().cursor,FALCON_ALERTS[1].created_timestamp);

  await poll(db,source,now+61,signal);
  assert.equal(db.prepare('SELECT count(*) n FROM cases').get().n,2,'replayed alerts are deduplicated');

  const stagesSeen=[];
  const analyze=async(stage,records,c)=>{
    stagesSeen.push([c.severity,stage]);
    assert.ok(records.length<=12);
    return {model:'test-model',usage:{inputTokens:100,outputTokens:40},
      summary:c.severity==='critical' ? 'LSASS memory was read by procdump on FIN-WS-042, consistent with credential theft.' : 'Sign-ins from distant locations for one account.',
      findings:[{type:'observation',recordIds:[1]}],gaps:['Whether the dump file left the host is unknown.'],
      investigation:{whatHappened:'procdump accessed LSASS memory under user jdoe.',targetedAsset:c.entity,technique:'T1003.001 LSASS Memory',
        impact:'Stolen credentials could enable lateral movement.',affectedAssets:[c.entity,'jdoe']},
      recommendations:[{priority:'critical',category:'identity',actionType:'reset_credentials',target:'jdoe',rationale:'Credentials on the host may be exposed.',highImpactContainment:false},
        {priority:'high',category:'containment',actionType:'isolate_host',target:c.entity,rationale:'Limit lateral movement while investigating.',highImpactContainment:true}]};
  };
  for(let i=0;i<20 && db.prepare('SELECT count(*) n FROM work').get().n;i++) await step(db,[source],analyze,now+120+i,signal);

  assert.deepEqual(stagesSeen.filter(([s])=>s==='critical').map(([,st])=>st),['triage','deep','advanced']);
  assert.deepEqual(stagesSeen.filter(([s])=>s==='medium').map(([,st])=>st),['triage']);

  const reports=db.prepare('SELECT case_id,outcome,body FROM investigation_reports').all();
  assert.equal(reports.length,2);
  const full=JSON.parse(reports.find(r=>r.case_id===critical.id).body);
  assert.equal(full.outcome,'escalated');
  assert.equal(full.status,'escalated');
  assert.equal(full.severity,'critical');
  assert.equal(full.alert.externalId,'cid123:ind:aaa:111');
  assert.deepEqual(full.stages.map(s=>s.stage),['triage','deep','advanced']);
  assert.match(full.summary,/LSASS memory was read/);
  assert.equal(full.investigation.whatHappened,'procdump accessed LSASS memory under user jdoe.');
  assert.deepEqual(full.techniques.map(x=>x.id),['T1003.001']);
  assert.deepEqual(full.recommendations.map(r=>r.actionType),['reset_credentials','isolate_host']);
  assert.equal(full.verification.verified,false);
  assert.match(full.advisory,/No remediation/);
  assert.equal(full.tokens.input,300);
  assert.equal(db.prepare("SELECT count(*) n FROM events WHERE kind='investigation_report'").get().n,2);
  assert.equal(db.prepare("SELECT count(*) n FROM defense_recommendations WHERE case_id=?").get(critical.id).n,2,'recommendations are deduplicated across stages');
  assert.equal(db.prepare("SELECT status FROM cases WHERE id=?").get(critical.id).status,'escalated','an AI verdict alone never closes a case');
});
