import assert from 'node:assert/strict';
import {test} from 'node:test';
import {once} from 'node:events';
import {createServer} from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,readdirSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {falcon,newState,pollOnce,readAlerts,server,settings,streamDetections} from '../../integrations/crowdstrike/alerts-mcp.mjs';
import {FALCON_TOOLS,caseFacts,gatherContext,plan,serviceCrowdstrike} from '../falcon.mjs';
import {ingestAlert,openDatabase,step} from '../engine.mjs';
import {validateSources} from '../source.mjs';

const token='x'.repeat(40);
const json=(body,status=200,headers={})=>new Response(JSON.stringify(body),{status,headers:{'content-type':'application/json',...headers}});
const noSleep=async()=>{};

test('FALCON_* names, CS_* fallback, member CID, gov clouds and read-only lock', () => {
  const c=settings({FALCON_CLIENT_ID:'id',FALCON_CLIENT_SECRET:'s',FALCON_BASE_URL:'https://api.us-gov-2.crowdstrike.mil',
    FALCON_MEMBER_CID:'0123456789ABCDEF0123456789abcdef',CS_MCP_TOKEN:token,CROWDSTRIKE_MAX_RETRIES:'5'});
  assert.equal(c.base,'https://api.us-gov-2.crowdstrike.mil');
  assert.equal(c.memberCid,'0123456789abcdef0123456789abcdef');
  assert.equal(c.retries,5);
  assert.equal(settings({CS_CLIENT_ID:'old',CS_CLIENT_SECRET:'s',CS_MCP_TOKEN:token}).clientId,'old');
  assert.throws(()=>settings({FALCON_CLIENT_ID:'id',FALCON_CLIENT_SECRET:'s',CS_MCP_TOKEN:token,CROWDSTRIKE_READ_ONLY:'false'}),/READ_ONLY/);
  assert.throws(()=>settings({FALCON_CLIENT_ID:'id',FALCON_CLIENT_SECRET:'s',CS_MCP_TOKEN:token,FALCON_MEMBER_CID:'nope'}),/MEMBER_CID/);
  assert.throws(()=>settings({FALCON_CLIENT_ID:'id',FALCON_CLIENT_SECRET:'s',CS_MCP_TOKEN:token,FALCON_BASE_URL:'https://evil.example'}),/BASE_URL/);
  assert.throws(()=>settings({CS_MCP_TOKEN:token}),/FALCON_CLIENT_ID/);
});

test('token request carries member_cid; 429 waits and retries; 401 re-authenticates once; writes are refused', async () => {
  const calls=[]; let queries=0, tokens=0;
  const fetchImpl=async(url,init)=>{
    calls.push({url,method:init.method,body:String(init.body ?? '')});
    if(url.endsWith('/oauth2/token')) return json({access_token:'t'+(++tokens),expires_in:1799},201);
    queries++;
    if(queries===1) return json({errors:[]},429,{'x-ratelimit-retryafter':String(Math.floor(Date.now()/1000)+1)});
    if(queries===2) return json({errors:[]},401);
    return json({resources:[]},200,{'x-ratelimit-limit':'6000','x-ratelimit-remaining':'5990'});
  };
  const state=newState();
  const client=falcon({base:'https://api.crowdstrike.com',clientId:'id',clientSecret:'s',memberCid:'a'.repeat(32),retries:3},fetchImpl,state,noSleep);
  await client.call('/alerts/queries/alerts/v2?limit=1');
  assert.match(calls[0].body,/member_cid=a{32}/);
  assert.equal(tokens,2,'a 401 forces one fresh token');
  assert.equal(state.retries,1);
  assert.deepEqual(state.rateLimit,{limit:6000,remaining:5990});
  const before=calls.length;
  await assert.rejects(client.call('/devices/entities/devices-actions/v2?action_name=contain',{method:'POST'}),/Blocked non-read-only/);
  await assert.rejects(client.call('/alerts/entities/alerts/v3',{method:'PATCH'}),/Blocked non-read-only/);
  assert.equal(calls.length,before,'blocked calls never reach the network');
});

test('pagination reads two pages per call and advances past a crowded timestamp with an offset cursor', async () => {
  const ts='2026-12-10T08:00:00.000Z', seen=[];
  const client={call:async(path,init)=>{
    if(init?.method==='POST') return {resources:JSON.parse(init.body).composite_ids.map(id=>({composite_id:id,created_timestamp:ts,severity:50,name:'x'}))};
    const q=new URL('https://x'+path).searchParams; seen.push(q.get('offset'));
    return {resources:Array.from({length:100},(_,i)=>`c:${q.get('offset')}:${i}`)};
  }};
  const page=await readAlerts(client,{lookback:24,filter:''},ts);
  assert.equal(page.items.length,200);
  assert.equal(page.cursor,ts+'#200');
  await readAlerts(client,{lookback:24,filter:''},page.cursor);
  assert.deepEqual(seen,['0','100','200','300']);
});

test('event stream detections trigger the next Alerts API read; idle polls stay local', async () => {
  const state=newState(), config={base:'https://api.crowdstrike.com',appId:'aisocbench',stream:true,pollMs:60_000,lookback:24,filter:''};
  let apiReads=0;
  const client={call:async path=>{
    if(path.startsWith('/sensors/entities/datafeed/v2')) return {resources:[{dataFeedURL:'https://firehose.crowdstrike.com/sensors/entities/datafeed/v1/0?appId=aisocbench',
      sessionToken:{token:'session'},refreshActiveSessionURL:'https://api.crowdstrike.com/sensors/entities/datafeed-actions/v1/0?appId=aisocbench&action_name=refresh_active_stream_session',
      refreshActiveSessionInterval:1800}]};
    apiReads++; return {resources:[]};
  }};
  const stop=new AbortController();
  const events=[{metadata:{offset:41,eventType:'AuthActivityAuditEvent'}},{metadata:{offset:42,eventType:'EppDetectionSummaryEvent'}}];
  let auth;
  const feed=async(url,init)=>{
    auth=init.headers.authorization;
    const body=new ReadableStream({start(c){
      c.enqueue(new TextEncoder().encode(events.map(e=>JSON.stringify(e)).join('\n')+'\n'));
      init.signal.addEventListener('abort',()=>c.error(new Error('aborted')));
    }});
    return new Response(body,{status:200});
  };
  const run=streamDetections(client,config,state,stop.signal,feed,noSleep);
  for(let i=0;i<50 && !state.pending;i++) await new Promise(r=>setTimeout(r,5));
  assert.equal(auth,'Token session');
  assert.equal(state.stream.detections,1);
  assert.equal(state.stream.offset,43);
  state.stream.state='connected';
  const now=Date.now();
  await pollOnce(client,config,state,'2026-12-10T08:00:00Z',now);
  assert.equal(apiReads,1,'a detection event makes the read due');
  state.pending=false;
  await pollOnce(client,config,state,'2026-12-10T08:00:00Z',now+1000);
  assert.equal(apiReads,1,'no detection and interval not elapsed: answered locally');
  await pollOnce(client,config,state,'2026-12-10T08:00:00Z',now+61_000);
  assert.equal(apiReads,2,'safety-net interval forces a read');
  stop.abort(); await run;
});

test('stage plans escalate L1 -> L3 and unsafe values never reach FQL', () => {
  const facts=caseFacts({entity:"FIN-WS-042"},{external_id:'cid:ind:aaa:111'},
    [{kind:'alert',detail:'Host: FIN-WS-042\nSHA256: '+'A'.repeat(64)+'\nIP: 10.1.2.3'}],true);
  assert.deepEqual(plan('triage',facts).map(s=>s.kind),['falcon_host','falcon_detection']);
  assert.deepEqual(plan('deep',facts).map(s=>s.kind),['falcon_host','falcon_detection','falcon_host_detections','falcon_intel']);
  assert.deepEqual(plan('advanced',facts).map(s=>s.kind).slice(-2),['falcon_hash_prevalence','falcon_vulnerabilities']);
  assert.equal(plan('deep',facts)[3].args.filter,`indicator:'${'a'.repeat(64)}'`);
  const evil=caseFacts({entity:"x'+hostname:*"},{external_id:"a'b"},[{kind:'alert',detail:"Host: pc'+platform_name:'Windows"}],true);
  assert.equal(evil.host,undefined); assert.equal(evil.composite,undefined);
  assert.equal(plan('advanced',evil).length,1,'only the aid-gated vulnerability step remains, and it is skipped without a host');
});

test('verification can never be CrowdStrike telemetry, API or MCP', () => {
  const base={tenant:'acme',source:'crowdstrike',telemetry:'crowdstrike',endpoint:'http://127.0.0.1:4181/mcp',tool:'crowdstrike_alerts',
    context:{endpoint:'http://127.0.0.1:4182/mcp'},allowClosureFor:['r1']};
  const verify=extra=>validateSources([{...base,verify:{source:'itsm',endpoint:'https://itsm.example/mcp',tool:'change_lookup',...extra}}]);
  assert.throws(()=>verify({telemetry:'crowdstrike'}),/independent/);
  assert.throws(()=>verify({tool:'falcon_search_detections'}),/independent/);
  assert.throws(()=>verify({endpoint:'http://localhost:4182/mcp'}),/independent/);
  assert.throws(()=>verify({endpoint:'http://localhost:4181/other'}),/distinct/);
  assert.equal(verify({}).at(0).verify.source,'itsm');
  assert.throws(()=>validateSources([{...base,context:{endpoint:'http://evil.example/mcp'}}]),/context/);
  assert.throws(()=>validateSources([{...base,pollSeconds:1}]),/pollSeconds/);
});

// Minimal stand-in for falcon-mcp: x-api-key auth, FastMCP-style one text block per list element, plus a write tool.
function fakeFalconMcp(apiKey,calls) {
  const tool=(name,ro=true)=>({name,inputSchema:{type:'object'},annotations:{readOnlyHint:ro,destructiveHint:!ro}});
  const tools=[...FALCON_TOOLS.filter(n=>n!=='falcon_search_indicators').map(n=>tool(n)),tool('falcon_search_indicators',false),
    tool('falcon_check_connectivity'),tool('falcon_update_detections',false)];
  // Shapes match falcon-mcp 0.20.2: searches return a {results, pagination} envelope (errors too), details a bare list.
  const envelope=results=>({results,pagination:{total:results.length,next:null}});
  const results={
    falcon_search_hosts:()=>envelope([{hostname:'FIN-WS-042',device_id:'b'.repeat(32),platform_name:'Windows',status:'normal',last_seen:'2026-12-10T08:00:00Z'}]),
    falcon_get_detection_details:()=>[{display_name:'Credential dumping',cmdline:'procdump.exe -ma lsass.exe',parent_details:{cmdline:'cmd.exe /c run.bat'}}],
    falcon_search_detections:()=>envelope([{error:'Failed to search detections: 403 access denied',details:{status_code:403}}]),
    falcon_search_vulnerabilities:args=>envelope([{cve:{id:'CVE-2026-0001',severity:'HIGH'},status:'open',filter:args.filter}]),
    falcon_check_connectivity:()=>({connected:true}),
  };
  return createServer(async(req,res)=>{
    if(req.headers['x-api-key']!==apiKey) return res.writeHead(401).end();
    if(req.method!=='POST') return res.writeHead(405).end();
    let raw=''; for await (const c of req) raw+=c;
    const body=JSON.parse(raw);
    const send=p=>res.writeHead(200,{'content-type':'application/json'}).end(JSON.stringify({jsonrpc:'2.0',id:body.id,...p}));
    if(body.method==='initialize') return send({result:{protocolVersion:body.params.protocolVersion,capabilities:{tools:{}},serverInfo:{name:'fake-falcon-mcp',version:'1'}}});
    if(body.method.startsWith('notifications/')) return res.writeHead(202).end();
    if(body.method==='tools/list') return send({result:{tools}});
    if(body.method==='tools/call') {
      calls.push(body.params);
      const out=results[body.params.name]?.(body.params.arguments) ?? [];
      return send({result:{content:[out].flat().map(r=>({type:'text',text:JSON.stringify(r)}))}});
    }
    send({error:{code:-32601,message:'unknown'}});
  });
}
async function listen(srv,t) {
  srv.listen(0,'127.0.0.1'); await once(srv,'listening');
  t.after(()=>new Promise(r=>{srv.closeAllConnections();srv.close(r);}));
  return `http://127.0.0.1:${srv.address().port}`;
}
function database(t) {
  const dir=mkdtempSync(join(tmpdir(),'soc-cs-int-'));
  const path=join(dir,'db.sqlite'), m=new DatabaseSync(path);
  const migDir=new URL('../../backend/app/migrations/',import.meta.url);
  for(const f of readdirSync(migDir).filter(f=>f.endsWith('.sql')).sort()) m.exec(readFileSync(new URL(f,migDir),'utf8'));
  m.prepare('INSERT INTO tenants VALUES (?,?)').run('acme','Acme'); m.close();
  const db=openDatabase(path);
  t.after(()=>{db.close();rmSync(dir,{recursive:true,force:true});});
  return {db,dir};
}

test('L1-L3 stages read allowlisted Falcon MCP context as falcon_* evidence that never closes a case', async t => {
  const calls=[], key='falcon-mcp-key-0123456789';
  const origin=await listen(fakeFalconMcp(key,calls),t);
  const {db,dir}=database(t);
  writeFileSync(join(dir,'key'),key);
  const [source]=validateSources([{tenant:'acme',source:'crowdstrike',telemetry:'crowdstrike',endpoint:'http://127.0.0.1:1/mcp',
    tool:'crowdstrike_alerts',context:{endpoint:origin+'/mcp',apiKeyFile:join(dir,'key')}}]);
  const now=Math.floor(Date.now()/1000);
  const id=ingestAlert(db,source,{external:'cid:ind:aaa:111',title:'Credential dumping',entity:'FIN-WS-042',rule:'51234',severity:'critical',
    detail:'Host: FIN-WS-042\nSHA256: '+'c'.repeat(64),techniques:[],time:now-60},now);
  const seen=[];
  const analyze=async(stage,records)=>{
    seen.push([stage,records.filter(r=>r.falcon).map(r=>r.kind),records.filter(r=>r.kind?.startsWith('falcon_')&&!r.falcon).length]);
    const i=records.findIndex(r=>r.kind==='falcon_host')+1 || 1;
    return {model:'m',summary:'s',findings:[{type:'observation',recordIds:[i]}]};
  };
  for(let i=0;i<10 && db.prepare('SELECT count(*) n FROM work').get().n;i++) await step(db,[source],analyze,now+i,AbortSignal.timeout(30000));
  assert.deepEqual(seen.map(s=>s[0]),['triage','deep','advanced']);
  assert.deepEqual(seen[0][1],['falcon_host','falcon_detection']);
  assert.deepEqual(seen[1][1],[],'L2 host history was denied (gap) and the intel tool is not read-only (skipped)');
  assert.equal(seen[1][2],2,'earlier Falcon evidence is carried into later stages');
  assert.deepEqual(seen[2][1],['falcon_vulnerabilities'],'repeat context is not duplicated; L3 adds open vulnerabilities by device id');
  const tools=calls.map(c=>c.name);
  assert.ok(tools.every(n=>FALCON_TOOLS.includes(n)),'only allowlisted tools are called');
  assert.ok(!tools.includes('falcon_search_indicators'),'a tool the server does not mark read-only is skipped');
  assert.equal(calls.find(c=>c.name==='falcon_search_vulnerabilities').arguments.filter,`aid:'${'b'.repeat(32)}'+status:'open'`);
  const ev=db.prepare("SELECT kind,source,detail FROM evidence WHERE case_id=? AND source='crowdstrike-mcp' ORDER BY kind").all(id);
  assert.deepEqual(ev.map(e=>e.kind),['falcon_detection','falcon_host','falcon_vulnerabilities']);
  assert.match(ev[0].detail,/parent_details\.cmdline=cmd\.exe/);
  assert.match(db.prepare("SELECT group_concat(message,' | ') m FROM events WHERE case_id=? AND kind='falcon_context'").get(id).m,/403 access denied/);
  assert.equal(db.prepare("SELECT count(*) n FROM evidence WHERE case_id=? AND kind='independent_verification'").get(id).n,0);
  assert.equal(db.prepare('SELECT status FROM cases WHERE id=?').get(id).status,'escalated');
});

test('worker publishes CrowdStrike health and answers Test Connection without exposing secrets', async t => {
  const key='falcon-mcp-key-0123456789', calls=[];
  const mcp=await listen(fakeFalconMcp(key,calls),t);
  const fetchImpl=async url=>url.endsWith('/oauth2/token') ? json({access_token:'secret-bearer',expires_in:1799},201) : json({resources:[]});
  const config={base:'https://api.crowdstrike.com',clientId:'id',clientSecret:'client-secret-value',token,lookback:24,filter:'',pollMs:60000,stream:false};
  const connector=await listen(server(config,falcon(config,fetchImpl)),t);
  assert.equal((await fetch(connector+'/status')).status,401,'status requires the connector token');
  const {db,dir}=database(t);
  writeFileSync(join(dir,'token'),token); writeFileSync(join(dir,'key'),key);
  const [source]=validateSources([{tenant:'acme',source:'crowdstrike',telemetry:'crowdstrike',endpoint:connector+'/mcp',tool:'crowdstrike_alerts',
    tokenFile:join(dir,'token'),context:{endpoint:mcp+'/mcp',apiKeyFile:join(dir,'key')}}]);
  db.prepare("INSERT INTO integration_tests(tenant_id,id,integration,requested_by,requested_at) VALUES ('acme','t1','crowdstrike','u',?)").run(1);
  await serviceCrowdstrike(db,[source],1000,AbortSignal.timeout(30000),{});
  const done=db.prepare("SELECT ok,result FROM integration_tests WHERE id='t1'").get();
  assert.equal(done.ok,1);
  const result=JSON.parse(done.result);
  assert.equal(result.api.probe.ok,true);
  assert.equal(result.mcp.falconConnected,true);
  assert.deepEqual(result.mcp.writableToolsExposed.sort(),['falcon_search_indicators','falcon_update_detections']);
  const status=db.prepare("SELECT status FROM integration_status WHERE tenant_id='acme'").get().status;
  assert.ok(!/client-secret-value|secret-bearer|falcon-mcp-key|x{40}/.test(status+done.result),'no credential is persisted');
  assert.equal(JSON.parse(status).mcp.tools.find(x=>x.name==='falcon_search_indicators').state,'blocked_not_read_only');
});
