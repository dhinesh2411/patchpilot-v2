import assert from 'node:assert/strict';
import {test} from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {dial} from '../voice/delivery.mjs';

function fixture(t) {
  const db=new DatabaseSync(':memory:');
  for(const file of ['001_identity.sql','002_workflow.sql','005_voice.sql']) db.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
  db.exec("INSERT INTO tenants VALUES ('test','Training'); INSERT INTO cases(tenant_id,id,title,severity,status,verdict,summary,entity,source,created_at,updated_at,closed_at) VALUES ('test','incident','Untrusted content','critical','investigating','inconclusive','private','internal-host','source',1,1,NULL); INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES ('test','incident','alert_received','private',1);");
  const dir=mkdtempSync(join(tmpdir(),'voice-qa-'));
  const key=join(dir,'test-key');
  writeFileSync(key,'fixture-credential');
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});
  const config={tenant:'test',fromEvent:1,apiKeyFile:key,assistantId:'assistant-fixture',phoneNumberId:'twilio-import-fixture',
    onCall:[{from:0,until:999999,number:'+12025550123'}]};
  return {db,config};
}
test('voice dispatch selects the on-call slot and stores the accepted provider reference exactly once',async t=>{
  const {db,config}=fixture(t);
  let calls=0;
  const provider=async(url,request)=>{
    assert.equal(url,'https://api.vapi.ai/call');
    const body=JSON.parse(request.body);
    assert.equal(body.phoneNumberId,config.phoneNumberId);
    assert.equal(body.customer.number,config.onCall[0].number);
    assert.doesNotMatch(request.body,/private|internal-host|Untrusted/);
    calls++;
    return Response.json({id:'call-fixture'},{status:201});
  };
  await dial(db,config,10,provider);
  await dial(db,config,11,provider);
  assert.equal(calls,1);
  assert.equal(db.prepare('SELECT provider_id FROM voice_calls').get().provider_id,'call-fixture');
});
test('ambiguous provider outcome does not redial; fallback can route the persisted event',async t=>{
  const {db,config}=fixture(t);
  let calls=0;
  const provider=async()=>{calls++;throw Error('disconnected');};
  await dial(db,config,10,provider);
  await dial(db,config,100,provider);
  assert.equal(calls,1);
  assert.equal(db.prepare('SELECT state FROM voice_calls').get().state,'uncertain');
  assert.equal(db.prepare("SELECT count(*) n FROM events WHERE kind='voice_unanswered'").get().n,1);
  assert.equal(db.prepare('SELECT status FROM cases').get().status,'investigating');
});
