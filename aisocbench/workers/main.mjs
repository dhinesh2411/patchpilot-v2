import {autoloadDotEnv, resolveAgentOrigin, resolveAgentToken, resolveFalconSearchConfig, resolveIngestPollSource} from './config.mjs';
import {publishInventory} from './inventory.mjs';
import {routes as voiceRoutes,dial} from './voice/delivery.mjs';
import {existsSync,readFileSync} from 'node:fs';
import {setTimeout as delay} from 'node:timers/promises';
import {openDatabase,poll,step} from './engine.mjs';
import {validateSources} from './source.mjs';
import {serviceCrowdstrike} from './falcon.mjs';
import {executeHunt, scheduleHunts} from './hunt.mjs';
import {runDetectionEngineeringCycle} from './detect_eng.mjs';
import {publishRiskScores} from './risk.mjs';
import {runCorrelationCycle} from './correlation.mjs';
import {startMonitor} from './monitor.mjs';
import {createServer} from 'node:http';

autoloadDotEnv();

// SOC_WORKER_SOURCES_AUTO_FILE is optional: compose points it at the file scripts/configure.py writes, if present.
const autoSources=(process.env.SOC_WORKER_SOURCES_AUTO_FILE ?? '').trim();
const sourcesFile=process.env.SOC_WORKER_SOURCES_FILE || (autoSources && existsSync(autoSources) ? autoSources : '');
const fileSources=sourcesFile?JSON.parse(readFileSync(sourcesFile,'utf8')):[];
const pollSource=resolveIngestPollSource();
const sources=validateSources(pollSource?[...fileSources,pollSource]:fileSources);
const db=openDatabase(process.env.SOC_DB ?? './data/soc-workbench.db');
const origin=resolveAgentOrigin();
const token=resolveAgentToken();
const model=(process.env.SOC_AI_MODEL ?? '').trim();
const detectEngModel=(process.env.DETECTION_ENGINEERING_MODEL ?? model).trim();
const searchConfig=resolveFalconSearchConfig();
const ingestTenants=[(process.env.SOC_INGEST_TENANT ?? '').trim()].filter(Boolean);
if(sources.length && (!token || !model)) throw Error('Configure the inference model and service credential.');
const controller=new AbortController();
for(const sig of ['SIGINT','SIGTERM']) process.once(sig,()=>controller.abort());
const health=createServer((request,response)=>{
  if(request.url!=='/health') return response.writeHead(404).end();
  db.prepare('SELECT 1').get();
  response.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({status:'available',sources:sources.length}));
});
health.listen(Number(process.env.SOC_WORKER_HEALTH_PORT??4174),'127.0.0.1');
async function analyze(role,records,c,prior,signal) {
  const response=await fetch(new URL('/v1/analyze',origin),{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+token},
    signal:AbortSignal.any([signal,AbortSignal.timeout(['triage','deep','advanced'].includes(role) ? 95000 : 50000)]),redirect:'error',body:JSON.stringify({role,model,context:{
      records:records.map((r,i)=>({seq:i+1,title:c.title,kind:r.kind,detail:r.detail,observed_at:r.observed_at})),
      incident:{severity:['low','medium','high','critical'].indexOf(c.severity)},prior}})});
  if(!response.ok) throw Error('Agent unavailable');
  return {...await response.json(),model};
}
const now=()=>Math.floor(Date.now()/1000);
const routes=voiceRoutes(process.env.SOC_VOICE_ROUTES_FILE);
const calls=(async()=>{
  while(routes.length && !controller.signal.aborted) {
    for(const route of routes) {
      try {await dial(db,route,now());}
      catch {console.error(JSON.stringify({event:'voice_worker_failed',tenant:route.tenant}));}
    }
    await delay(1000,undefined,{signal:controller.signal}).catch(()=>{});
  }
})();
let nextInventory=0;
const crowdstrikeState={};
// Background intelligence worker intervals
const HUNT_INTERVAL=Number(process.env.THREAT_HUNT_INTERVAL_SECONDS??900);
const DETECT_ENG_INTERVAL=Number(process.env.DETECTION_ENGINEERING_INTERVAL_SECONDS??1800);
const CORRELATION_INTERVAL=Number(process.env.CORRELATION_WINDOW_SECONDS??900);
const RISK_INTERVAL=Number(process.env.RISK_ASSESSMENT_INTERVAL_SECONDS??3600);
let nextHunt=0,nextDetectEng=0,nextCorrelation=0,nextRisk=0;
const workerHeartbeats={};
if(ingestTenants.length) startMonitor(db,ingestTenants[0],workerHeartbeats);
try {
  while(!controller.signal.aborted) {
    const t=now();
    if(t>=nextInventory){publishInventory(db,sources,routes,Boolean(model&&token),t,ingestTenants);nextInventory=t+60;}
    try {await serviceCrowdstrike(db,sources,t,controller.signal,crowdstrikeState);}
    catch {console.error(JSON.stringify({event:'crowdstrike_status_failed'}));}
    for(const source of sources) {
      try {await poll(db,source,t,controller.signal);}
      catch {console.error(JSON.stringify({event:'poll_failed',source:source.source,tenant:source.tenant}));}
    }
    const busy=await step(db,sources,analyze,t,controller.signal);
    // Background workers: run after alert flow on their own intervals; each catches its own errors.
    if(ingestTenants.length) {
      const tenant=ingestTenants[0]; // single-tenant pilot
      if(t>=nextHunt){
        try{
          const apps=db.prepare('SELECT application_id FROM application_assets WHERE tenant_id=?').all(tenant);
          scheduleHunts(db,tenant,apps,t);
          if((process.env.THREAT_HUNTING_ENABLED ?? 'false')==='true' && searchConfig){
            const queued=db.prepare("SELECT * FROM threat_hunts WHERE tenant_id=? AND status='queued' ORDER BY created_at LIMIT 1").get(tenant);
            if(queued) await executeHunt(db,queued,searchConfig,t);
          }
          workerHeartbeats.hunt=Date.now();
        }
        catch(e){console.error(JSON.stringify({event:'hunt_schedule_failed',error:e.message}));}
        nextHunt=t+HUNT_INTERVAL;
      }
      if(t>=nextDetectEng){
        try{await runDetectionEngineeringCycle(db,tenant,origin,token,detectEngModel,t);workerHeartbeats.detect_eng=Date.now();}
        catch(e){console.error(JSON.stringify({event:'detect_eng_failed',error:e.message}));}
        nextDetectEng=t+DETECT_ENG_INTERVAL;
      }
      if(t>=nextCorrelation){
        try{runCorrelationCycle(db,tenant,t);workerHeartbeats.correlation=Date.now();}
        catch(e){console.error(JSON.stringify({event:'correlation_failed',error:e.message}));}
        nextCorrelation=t+CORRELATION_INTERVAL;
      }
      if(t>=nextRisk){
        try{publishRiskScores(db,tenant,t);workerHeartbeats.risk=Date.now();}
        catch(e){console.error(JSON.stringify({event:'risk_failed',error:e.message}));}
        nextRisk=t+RISK_INTERVAL;
      }
    }
    if(!busy) await delay(500,undefined,{signal:controller.signal}).catch(()=>{});
  }
} finally {controller.abort();await calls;health.close();db.close();}
