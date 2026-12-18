// Worker half of scripts/e2e_fake_crowdstrike.py: a fake Falcon API -> the real read-only connector -> the real worker
// pipeline against a temporary database and inference agent. Never touches the running workbench.
//   node scripts/e2e_fake_crowdstrike.mjs <db> <agentOrigin> <agentToken> <model> <tenant>
import {once} from 'node:events';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openDatabase,poll,step} from '../workers/engine.mjs';
import {validateSources} from '../workers/source.mjs';
import {falcon,server} from '../integrations/crowdstrike/alerts-mcp.mjs';

const [dbPath,agentOrigin,agentToken,model,tenant]=process.argv.slice(2);
const iso=offset=>new Date(Date.now()-offset*1000).toISOString();
const ALERTS=[
  {composite_id:'e2e:ind:lsass:1',created_timestamp:iso(900),product:'epp',severity:90,severity_name:'Critical',pattern_id:51234,
    display_name:'Credential dumping via LSASS memory access',description:'procdump.exe opened LSASS with PROCESS_VM_READ and wrote a '+
    'minidump to C:\\Users\\Public\\out.dmp, consistent with credential theft. The parent process was an interactive cmd.exe session '+
    'started by jdoe outside business hours.',tactic:'Credential Access',technique:'OS Credential Dumping: LSASS Memory',
    technique_id:'T1003.001',cmdline:'procdump.exe -accepteula -ma lsass.exe C:\\Users\\Public\\out.dmp',
    parent_details:{cmdline:'cmd.exe /c C:\\Users\\Public\\p.bat'},filename:'procdump.exe',sha256:'b'.repeat(64),user_name:'jdoe',
    device:{hostname:'FIN-WS-042',platform_name:'Windows',local_ip:'10.20.4.42',external_ip:'198.51.100.7'}},
];
const calls=[];
async function fakeFetch(url,init={}) {
  calls.push((init.method??'GET')+' '+new URL(url).pathname);
  const json=body=>new Response(JSON.stringify(body),{status:200,headers:{'content-type':'application/json'}});
  if(String(url).endsWith('/oauth2/token')) return json({access_token:'fake',expires_in:1799});
  if(String(url).includes('/alerts/queries/alerts/v2')) return json({resources:ALERTS.map(a=>a.composite_id)});
  if(String(url).endsWith('/alerts/entities/alerts/v2')) return json({resources:ALERTS});
  return new Response('not found',{status:404});
}

const dir=mkdtempSync(join(tmpdir(),'soc-e2e-cs-'));
const token='e2e-connector-'+crypto.randomUUID().replaceAll('-','');
writeFileSync(join(dir,'cs.token'),token);
const config={base:'https://api.crowdstrike.com',clientId:'fake',clientSecret:'fake',token,lookback:24,filter:''};
const connector=server(config,falcon(config,fakeFetch));
connector.listen(0,'127.0.0.1');await once(connector,'listening');
const [source]=validateSources([{tenant,source:'crowdstrike',endpoint:`http://127.0.0.1:${connector.address().port}/mcp`,
  tool:'crowdstrike_alerts',tokenFile:join(dir,'cs.token')}]);
const db=openDatabase(dbPath);
async function analyze(role,records,c,prior,signal) {
  const res=await fetch(new URL('/v1/analyze',agentOrigin),{method:'POST',signal:AbortSignal.any([signal,AbortSignal.timeout(60000)]),
    headers:{'content-type':'application/json',authorization:'Bearer '+agentToken},body:JSON.stringify({role,model,context:{
      records:records.map((r,i)=>({seq:i+1,title:c.title,kind:r.kind,detail:r.detail,observed_at:r.observed_at})),
      incident:{severity:['low','medium','high','critical'].indexOf(c.severity)},prior}})});
  if(!res.ok) { console.error(JSON.stringify({event:'agent_error',role,status:res.status,body:(await res.text()).slice(0,300)})); throw Error('Agent unavailable '+res.status); }
  return {...await res.json(),model};
}
const started=Date.now();
const signal=AbortSignal.timeout(300000);
try {
  await poll(db,source,Math.floor(Date.now()/1000),signal);
  for(;;) {
    const done=db.prepare("SELECT outcome FROM investigation_reports WHERE tenant_id=? LIMIT 1").get(tenant);
    if(done) break;
    if(Date.now()-started>290000) throw Error('timed out waiting for the investigation report');
    const busy=await step(db,[source],analyze,Math.floor(Date.now()/1000),signal);
    if(!busy) await new Promise(r=>setTimeout(r,300));
  }
  const c=db.prepare('SELECT id,title,severity,status FROM cases WHERE tenant_id=?').get(tenant);
  const stages=db.prepare("SELECT kind FROM reports WHERE tenant_id=? AND case_id=? ORDER BY created_at").all(tenant,c.id).map(r=>r.kind);
  const report=db.prepare("SELECT outcome FROM investigation_reports WHERE tenant_id=? AND case_id=?").get(tenant,c.id);
  console.log(JSON.stringify({ok:true,seconds:Math.round((Date.now()-started)/1000),case:c,stages,outcome:report.outcome,
    falconCalls:[...new Set(calls)]}));
} catch(error) {
  console.log(JSON.stringify({ok:false,reason:error.message,falconCalls:[...new Set(calls)]}));
  process.exitCode=1;
} finally {
  db.close();
  connector.closeAllConnections();connector.close();
  rmSync(dir,{recursive:true,force:true});
}
