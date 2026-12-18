import {existsSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {mcp} from './mcp.mjs';
import {realAnalyst} from './real-agent.mjs';
import {poll,step,openDatabase} from '../engine.mjs';
import {validateSources} from '../source.mjs';

const path=process.env.SOC_DB;
if (!path || !existsSync(path) || !process.env.REHEARSAL_MODEL || !process.env.REHEARSAL_OLLAMA) {
  throw Error('Set SOC_DB, REHEARSAL_MODEL and loopback REHEARSAL_OLLAMA. Provision an isolated exercise tenant first.');
}
const check=new DatabaseSync(path,{readOnly:true});
try {
  if(check.prepare('PRAGMA application_id').get().application_id!==0x53565832 ||
    check.prepare("SELECT count(*) AS n FROM tenants").get().n!==1 ||
    !check.prepare("SELECT 1 FROM tenants WHERE id='exercise'").get() ||
    check.prepare("SELECT 1 FROM cases WHERE source!='training-siem' LIMIT 1").get())
    throw Error('Only an isolated greenfield database containing the single exercise tenant and training records is accepted.');
} finally {check.close();}
const db=openDatabase(path);
const cleanup=[];
try {
  const now=()=>Math.floor(Date.now()/1000);
  const time=now(), signal=AbortSignal.timeout(180000);
  const bind=fn=>cleanup.unshift(fn);
  const alert={externalId:'training-change-001',entity:'training-workstation-07',rule:'planned-maintenance',
    title:'Training · Scheduled workstation update',detail:'The training sensor observed a service restart during the maintenance window.',observedAt:time,severity:'low'};
  const endpoint=await mcp(bind,'training_read_alerts',()=>({items:[alert],cursor:'training-1'}));
  const verify=await mcp(bind,'training_read_changes',args=>({...args,changeId:'TRAIN-001',status:'authorized_change',observedAt:now()}));
  const sources=validateSources([{tenant:'exercise',source:'training-siem',tool:'training_read_alerts',endpoint,allowClosureFor:[alert.rule],
    verify:{source:'training-change-register',endpoint:verify,tool:'training_read_changes'}}]);
  await poll(db,sources[0],time,signal);
  const analyst=await realAnalyst(bind);
  for(let i=0;i<4;i++) {
    const worked=await step(db,sources,analyst,now(),signal);
    if(!worked) break;
  }
  const summary=db.prepare("SELECT status, verdict, id FROM cases WHERE tenant_id='exercise' AND source='training-siem'").all();
  if(!summary.some(c=>c.status==='closed')) throw Error('Review the training case timeline; independent closure has not passed.');
  console.log(JSON.stringify({fixture:'controlled MCP records',model:process.env.REHEARSAL_MODEL,cases:summary}));
} finally {for(const close of cleanup) await close();db.close();}
