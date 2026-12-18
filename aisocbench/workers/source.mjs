import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {openMcpSession, validToolData} from './transport.mjs';

const identifier = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/;
function binding(value, allowHttp=true) {
  const type = value.type ?? 'mcp';
  if (type !== 'mcp' && (!allowHttp || type !== 'http')) throw Error('Invalid source type');
  const url = new URL(value.endpoint);
  const local = ['localhost','127.0.0.1','[::1]'].includes(url.hostname);
  if (type === 'http') {
    if ((url.protocol !== 'https:' && !(local && url.protocol === 'http:')) || url.username || url.password || url.hash)
      throw Error('Invalid HTTP source binding');
    return {...value, type:'http', endpoint:url.href};
  }
  if ((url.protocol !== 'https:' && !(local && url.protocol === 'http:')) ||
      url.username || url.password || url.search || url.hash || !identifier.test(value.tool ?? '')) throw Error('Invalid read-tool binding');
  if (value.args != null && (Array.isArray(value.args) || typeof value.args !== 'object')) throw Error('Invalid fixed tool arguments');
  return {...value, endpoint:url.href};
}
// Loopback aliases name the same server, so they must not count as distinct endpoints.
const site=endpoint=>{const u=new URL(endpoint);return u.protocol+(['localhost','127.0.0.1','[::1]'].includes(u.hostname)?'loopback':u.hostname)+':'+(u.port||u.protocol);};
export function validateSources(entries) {
  if (!Array.isArray(entries) || entries.length > 32) throw Error('Configure up to 32 sources');
  const seen=new Set();
  return entries.map(entry=>{
    const key=JSON.stringify([entry.tenant,entry.source]);
    if (![entry.tenant,entry.source].every(x=>typeof x==='string' && identifier.test(x)) || seen.has(key)) throw Error('Invalid or repeated tenant/source');
    seen.add(key);
    const input=binding(entry);
    if (entry.allowClosureFor && (!Array.isArray(entry.allowClosureFor) || entry.allowClosureFor.some(rule=>!identifier.test(rule)))) throw Error('Invalid closure policy');
    if (entry.allowFalsePositiveFor && (!Array.isArray(entry.allowFalsePositiveFor) ||
        entry.allowFalsePositiveFor.some(rule=>!identifier.test(rule) || !entry.allowClosureFor?.includes(rule))))
      throw Error('False positive closure requires a separately approved closure rule');
    if (entry.pollSeconds!=null && (!Number.isInteger(entry.pollSeconds) || entry.pollSeconds<5 || entry.pollSeconds>3600)) throw Error('pollSeconds must be 5-3600');
    if (entry.telemetry!=null && !identifier.test(entry.telemetry)) throw Error('Invalid telemetry label');
    if (entry.context) {
      // Read-only Falcon MCP context binding; the worker only ever calls its fixed tool allowlist (falcon.mjs).
      const url=new URL(entry.context.endpoint);
      const local=['localhost','127.0.0.1','[::1]'].includes(url.hostname);
      if ((url.protocol!=='https:' && !(local && url.protocol==='http:')) || url.username || url.password || url.search || url.hash ||
          (entry.context.apiKeyFile!=null && typeof entry.context.apiKeyFile!=='string')) throw Error('Invalid context binding');
      input.context={endpoint:url.href,apiKeyFile:entry.context.apiKeyFile,telemetry:entry.context.telemetry ?? entry.telemetry};
    }
    if (entry.verify) {
      input.verify=binding(entry.verify, false);
      if (!identifier.test(input.verify.source ?? '') || input.verify.source===entry.source || site(input.verify.endpoint)===site(input.endpoint))
        throw Error('Verification requires a distinct source and endpoint origin');
      // CrowdStrike API and Falcon MCP read the same telemetry: neither may verify alerts from the other.
      const shared=[entry.telemetry,input.context?.telemetry].filter(Boolean);
      if (shared.includes(entry.verify.telemetry) || /^(falcon|crowdstrike)_/i.test(input.verify.tool) ||
          (input.context && site(input.verify.endpoint)===site(input.context.endpoint)))
        throw Error('Verification must come from telemetry independent of the alert source');
    }
    return input;
  });
}
export async function readTool(config, params, signal) {
  const token=config.tokenFile ? readFileSync(config.tokenFile,'utf8').trim() : undefined;
  return openMcpSession(config.endpoint,token,signal,async (inventory,call)=>{
    const tool=inventory.find(x=>x.name===config.tool);
    const args={...config.args,...params};
    if(!tool || tool.blocked || (config.fingerprint && config.fingerprint!==tool.fingerprint) ||
      !validToolData(tool.inputSchema,args)) throw Error('Read tool rejected by binding');
    return call(tool.name,args);
  });
}
export async function readHttp(config, params={}, signal) {
  const url=new URL(config.endpoint);
  for(const [k,v] of Object.entries(params)) {
    if(v!==undefined && v!==null) url.searchParams.set(k,String(v));
  }
  const token=(typeof config.token==='string' ? config.token.trim() : '') || (config.tokenFile ? readFileSync(config.tokenFile,'utf8').trim() : '');
  const headers={accept:'application/json'};
  if(token) headers.authorization='Bearer '+token;
  const combined=signal ? AbortSignal.any([signal,AbortSignal.timeout(30000)]) : AbortSignal.timeout(30000);
  const res=await fetch(url,{method:'GET',headers,signal:combined,redirect:'error'});
  if(!res.ok) throw Error('HTTP poll failed: '+res.status);
  return res.json();
}
export function field(row,path) {
  if(typeof path!=='string' || !path) return undefined;
  for(const key of path.split('.')) {
    if(!row || typeof row!=='object' || !Object.hasOwn(row,key)) return undefined;
    row=row[key];
  }
  return row;
}
function redactSecrets(text) {
  return text
    .replace(/-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+PRIVATE KEY-----/g,'[redacted]')
    .replace(/\b(?:(?:Bearer|Basic)\s+[a-z0-9._~+/=-]+|(?:nvapi-|sk[-_]|gh[pous]_|github_pat_|glpat-|hf_|gsk_|pplx-|csk-|r8_|xox[baprs]-)[a-z0-9_-]{12,})/gi,'[redacted]')
    .replace(/\b(?:AIza[0-9A-Za-z_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16})/g,'[redacted]')
    .replace(/\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b/g,'[redacted]')
    .replace(/(https?:\/\/)[^:\s/@]+:[^@\s/@]+@/gi,'$1[redacted]@')
    .replace(/(['"]?)\b(password|passwd|pwd|secret|token|api_key|apikey|access_token|refresh_token|client_secret|authorization)\1\s*([=:])\s*(?:(['"])[^'"\r\n]*\4|[^\s&;,)"']+)/gi,'$1$2$1$3$4[redacted]$4');
}
function clean(value,max) {
  if(typeof value!=='string' || !value.trim() || value.length>max) throw Error('Invalid mapped field');
  return redactSecrets(value.trim());
}
function techniqueIds(raw) {
  const values = Array.isArray(raw) ? raw.slice(0,64) : [raw];
  return [...new Set(values.filter(value=>typeof value==='string' && value.length<24)
    .map(value=>value.trim().toUpperCase()).filter(value=>/^T\d{4}(?:\.\d{3})?$/.test(value)))].slice(0,16);
}
const severityMap={1:'low',2:'low',3:'medium',4:'high',5:'critical',info:'low',informational:'low',notice:'low',debug:'low',warn:'medium',warning:'medium',error:'high',err:'high',fatal:'critical',emergency:'critical',alert:'critical',panic:'critical'};
function normalizeHttpRow(row,map) {
  if(!row || typeof row!=='object' || Array.isArray(row)) throw Error('Invalid mapped field');
  const pick=(mappedKey,...keys)=>{
    for(const k of [map[mappedKey],...keys]) {
      const v=field(row,k);
      if(v!==undefined && v!==null && (typeof v!=='string' || v.trim()!=='')) return v;
    }
    return undefined;
  };
  const sourceType=pick('sourceType','sourceType','source_type','category','log_type');
  let observedAt=pick('observedAt','observedAt','observed_at','timestamp','ts','time','created_at');
  if(typeof observedAt==='number' && observedAt>=1e12) observedAt=Math.floor(observedAt/1000);
  const rawSev=pick('severity','severity','level','priority');
  const sevKey=typeof rawSev==='number' ? rawSev : typeof rawSev==='string' ? rawSev.trim().toLowerCase() : undefined;
  const severity=severityMap[sevKey] ?? (typeof rawSev==='string' ? rawSev : String(rawSev ?? ''));
  const entity=pick('entity','entity','actor','user','username','account','host','hostname','src_ip','client_ip','ip','resource','target');
  const rule=pick('rule','rule','rule_id','event_type','eventType','action','signature','event') ?? sourceType;
  const title=pick('title','title','summary','event') ?? (sourceType && rule ? `[${sourceType}] ${rule}` : rule);
  const rawDetail=pick('detail','detail','message','msg','raw','description');
  const detailVal=rawDetail && typeof rawDetail==='object' ? JSON.stringify(rawDetail) : rawDetail;
  const summaryFields=['source_type','sourceType','method','path','status','src_ip','dst_ip','dst_port','user','host','action','command','region','service']
    .map(k=>Object.hasOwn(row,k) && row[k]!=null && row[k]!=='' ? `${k}=${row[k]}` : null).filter(Boolean).join(' ');
  const detailText=redactSecrets(String(detailVal ?? (summaryFields || title || rule || '')).trim()).slice(0,2000);
  const rawExt=pick('externalId','externalId','external_id','id','event_id','eventId');
  const ext=(typeof rawExt==='number' && Number.isFinite(rawExt) ? String(rawExt) : rawExt) ??
    (entity && rule ? 'http-'+createHash('sha256').update(JSON.stringify([sourceType,observedAt,entity,rule,title,detailText])).digest('hex').slice(0,24) : undefined);
  const optStr=(value,max)=>typeof value==='string' && value.trim() ? redactSecrets(value.trim()).slice(0,max) : undefined;
  const optList=raw=>(Array.isArray(raw) ? raw : typeof raw==='string' ? [raw] : [])
    .filter(v=>typeof v==='string' && v.trim()).map(v=>redactSecrets(v.trim()).slice(0,128)).slice(0,32);
  const agentId=optStr(pick('agentId','agentId','agent_id','device_id'),128);
  const hostname=optStr(pick('hostname','hostname','host','host_name'),200);
  const ips=[...new Set([
    ...optList(pick('ips','ips','source_ips')),
    ...[pick('ip','ip','src_ip','client_ip','local_ip','external_ip')].filter(v=>typeof v==='string' && v.trim()).map(v=>redactSecrets(v.trim()).slice(0,64)),
  ])].slice(0,16);
  const hostGroups=optList(pick('hostGroups','hostGroups','host_groups','groups'));
  const tags=optList(pick('tags','tags','sensor_tags','labels'));
  const sourceProducts=optList(pick('sourceProducts','sourceProducts','source_products','product','vendor'));
  const applicationId=optStr(pick('applicationId','applicationId','application_id','endpointId','endpoint_id','app','endpoint'),64);
  const cloudAccountId=optStr(pick('cloudAccountId','cloudAccountId','cloud_account_id','aws_account_id','azure_subscription_id'),128);
  const cloudResourceId=optStr(pick('cloudResourceId','cloudResourceId','cloud_resource_id','resource_id'),200);
  return {
    externalId:ext,
    title:typeof title==='string' ? redactSecrets(title).slice(0,180) : title,
    entity,
    rule,
    detail:detailText,
    severity,
    observedAt,
    techniques:pick('techniques','techniques','mitre_techniques','attack_techniques'),
    ...(agentId ? {agentId} : {}),
    ...(hostname ? {hostname} : {}),
    ...(ips.length ? {ips} : {}),
    ...(hostGroups.length ? {hostGroups} : {}),
    ...(tags.length ? {tags} : {}),
    ...(sourceProducts.length ? {sourceProducts} : {}),
    ...(applicationId ? {applicationId} : {}),
    ...(cloudAccountId ? {cloudAccountId} : {}),
    ...(cloudResourceId ? {cloudResourceId} : {}),
  };
}
export function page(config,result,now) {
  const map=config.mapping ?? {};
  const isHttp=config.type==='http';
  const rows=isHttp && Array.isArray(result) ? result
    : field(result,map.items ?? 'items') ?? (isHttp ? (result?.events ?? result?.logs ?? result?.alerts) : undefined);
  const cursor=field(result,map.cursor ?? 'cursor') ?? (isHttp ? (result?.nextCursor ?? result?.next_cursor ?? null) : null);
  if(!Array.isArray(rows) || rows.length>250 || (cursor!=null && (typeof cursor!=='string' || cursor.length>512))) throw Error('Invalid page');
  const optText=(value,max)=>typeof value==='string' && value.trim() ? redactSecrets(value.trim()).slice(0,max) : undefined;
  const optGroups=value=>(Array.isArray(value) ? value : typeof value==='string' ? [value] : [])
    .filter(v=>typeof v==='string' && v.trim()).map(v=>redactSecrets(v.trim()).slice(0,128)).slice(0,32);
  const alerts=rows.map(rawRow=>{
    const row=isHttp ? normalizeHttpRow(rawRow,map) : rawRow;
    const get=k=>isHttp ? row[k] : field(row,map[k] ?? k);
    const observed=get('observedAt');
    const time=typeof observed==='number' ? observed : Date.parse(observed)/1000;
    const severity=clean(get('severity'),12).toLowerCase();
    if(!Number.isSafeInteger(Math.floor(time)) || time<=0 || time>now+60 || !['low','medium','high','critical'].includes(severity)) throw Error('Invalid alert time or severity');
    const agentId=optText(get('agentId'),128);
    const hostname=optText(get('hostname'),200);
    const ips=optGroups(get('ips') ?? get('ip')).slice(0,16);
    const hostGroups=optGroups(get('hostGroups'));
    const tags=optGroups(get('tags'));
    const sourceProducts=optGroups(get('sourceProducts')).slice(0,16);
    const applicationId=optText(get('applicationId'),64);
    const cloudAccountId=optText(get('cloudAccountId'),128);
    const cloudResourceId=optText(get('cloudResourceId'),200);
    return {external:clean(get('externalId'),160),title:clean(get('title'),180),entity:clean(get('entity'),200),rule:clean(get('rule'),128),
      detail:clean(get('detail'),2000),techniques:techniqueIds(get('techniques')),severity,time:Math.floor(time),
      ...(agentId ? {agentId} : {}),
      ...(hostname ? {hostname} : {}),
      ...(ips.length ? {ips} : {}),
      ...(hostGroups.length ? {hostGroups} : {}),
      ...(tags.length ? {tags} : {}),
      ...(sourceProducts.length ? {sourceProducts} : {}),
      ...(applicationId ? {applicationId} : {}),
      ...(cloudAccountId ? {cloudAccountId} : {}),
      ...(cloudResourceId ? {cloudResourceId} : {}),
    };
  });
  return {alerts,cursor};
}
