import {readFileSync} from 'node:fs';

function atomic(db,fn) {
  db.exec('BEGIN IMMEDIATE');
  try {const out=fn();db.exec('COMMIT');return out;} catch(e) {db.exec('ROLLBACK');throw e;}
}
export function routes(file) {
  if(!file) return [];
  const items=JSON.parse(readFileSync(file,'utf8'));
  const tenants=new Set();
  if(!Array.isArray(items)||items.length>100) throw Error('Invalid voice routes');
  for(const c of items) {
    if(!/^[a-zA-Z0-9_.-]{1,80}$/.test(c.tenant) || tenants.has(c.tenant) || !Number.isSafeInteger(c.fromEvent) || c.fromEvent<1 ||
      ![c.assistantId,c.phoneNumberId].every(id=>typeof id==='string' && /^[a-zA-Z0-9_-]{1,128}$/.test(id)) ||
      !c.apiKeyFile || !Array.isArray(c.onCall) || c.onCall.length>100) throw Error('Invalid tenant voice route');
    tenants.add(c.tenant);
    const entries=[...c.onCall].sort((a,b)=>a.from-b.from);
    for(let i=0;i<entries.length;i++) {
      const slot=entries[i];
      if(!Number.isSafeInteger(slot.from)||!Number.isSafeInteger(slot.until)||slot.from>=slot.until ||
         (i && entries[i-1].until>slot.from)|| !/^\+[1-9]\d{7,14}$/.test(slot.number)) throw Error('Invalid on-call interval');
    }
  }
  return items;
}
function audit(db,row,kind,summary,now) {
  db.prepare('INSERT INTO events(tenant_id,case_id,kind,message,created_at) VALUES (?,?,?,?,?)').run(row.tenant_id,row.case_id,kind,summary,now);
}
export async function dial(db,c,now,send=fetch) {
  const job=atomic(db,()=>{
    db.prepare(`INSERT OR IGNORE INTO voice_calls(tenant_id,case_id,event_id,state,due)
      SELECT e.tenant_id,e.case_id,e.id,'queued',? FROM events e
      JOIN cases c ON c.tenant_id=e.tenant_id AND c.id=e.case_id
      WHERE e.tenant_id=? AND e.id>=? AND e.kind='alert_received' AND c.severity='critical'
      AND NOT EXISTS(SELECT 1 FROM voice_calls v WHERE v.tenant_id=e.tenant_id AND v.event_id=e.id) ORDER BY e.id LIMIT 100`)
      .run(now,c.tenant,c.fromEvent);
    const row=db.prepare(`SELECT * FROM voice_calls WHERE tenant_id=? AND state IN ('queued','sending','accepted') AND due<=? ORDER BY due,event_id LIMIT 1`).get(c.tenant,now);
    if(!row) return null;
    const current=db.prepare('SELECT status FROM cases WHERE tenant_id=? AND id=?').get(row.tenant_id,row.case_id);
    if(row.state!=='queued' || current.status==='closed') {
      db.prepare("UPDATE voice_calls SET state=? WHERE tenant_id=? AND event_id=?").run(current.status==='closed'?'cancelled':'uncertain',c.tenant,row.event_id);
      if(current.status!=='closed') audit(db,row,'voice_unanswered','Call confirmation timed out. Notify the fallback route.',now);
      return null;
    }
    db.prepare("UPDATE voice_calls SET state='sending',due=?,attempts=attempts+1 WHERE tenant_id=? AND event_id=?").run(now+60,c.tenant,row.event_id);
    return row;
  });
  if(!job) return;
  let state='failed',id=null;
  const onCall=c.onCall.find(slot=>slot.from<=now && now<slot.until);
  if(onCall) {
    try {
      const secret=readFileSync(c.apiKeyFile,'utf8').trim();
      if(!secret) throw Error('Missing provider credential');
      const response=await send('https://api.vapi.ai/call',{method:'POST',redirect:'error',signal:AbortSignal.timeout(12000),
        headers:{Authorization:'Bearer '+secret,'Content-Type':'application/json'},body:JSON.stringify({
          assistantId:c.assistantId,phoneNumberId:c.phoneNumberId,customer:{number:onCall.number},name:'SOC '+job.case_id.slice(0,8),
          assistantOverrides:{firstMessage:'Autonomous SOC Workbench detected a critical incident. Case reference '+job.case_id.slice(0,8)+'. Review the authenticated console for the evidence and response status.',
            variableValues:{incident_id:job.case_id,severity:'critical'}}})});
      if(response.status===429 && job.attempts<3) state='queued';
      else if(response.ok) {
        let raw='';
        for await(const chunk of response.body){raw+=Buffer.from(chunk).toString();if(raw.length>64000)throw Error('Invalid acknowledgment');}
        id=JSON.parse(raw)?.id;
        if(typeof id!=='string' || !/^[\w-]{1,128}$/.test(id))throw Error('Invalid acknowledgment');
        state='accepted';
      } else if(response.status>=500) state='uncertain';
    } catch {state='uncertain';id=null;}
  }
  atomic(db,()=>{
    const done=db.prepare("UPDATE voice_calls SET state=?,provider_id=?,due=? WHERE tenant_id=? AND event_id=? AND state='sending'")
      .run(state,id,now+(state==='accepted'?3600:60),c.tenant,job.event_id);
    if(!done.changes)return;
    if(state==='accepted')audit(db,job,'voice_accepted','Provider accepted the critical incident call.',now);
    if(['failed','uncertain'].includes(state))audit(db,job,'voice_unanswered','Call delivery was not confirmed. Notify the fallback route.',now);
  });
}
