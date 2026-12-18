import {existsSync, readFileSync} from 'node:fs';
import {dirname, isAbsolute, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export function readSecret(env,key) {
  const file=(env[key+'_FILE'] ?? '').trim();
  const val=(env[key] ?? '').trim();
  if(file && val) throw Error('Configure one source for '+key);
  return file ? readFileSync(file,'utf8').trim() : val;
}

function runningUnderTest() {
  return Boolean(
    process.env.NODE_TEST_CONTEXT
    || process.env.VITEST
    || process.env.SOC_SKIP_DOTENV === '1'
    || process.execArgv.includes('--test')
  );
}

export function autoloadDotEnv(root=REPO_ROOT) {
  if(runningUnderTest()) return;
  const explicit=(process.env.SOC_ENV_FILE ?? '').trim();
  const candidates=[];
  if(explicit) candidates.push(isAbsolute(explicit) ? explicit : join(root, explicit));
  candidates.push(join(root, '.env'), join(root, 'detections', '.env'));
  const seen=new Set();
  for(const path of candidates) {
    const resolved=resolve(path);
    if(seen.has(resolved) || !existsSync(resolved)) continue;
    seen.add(resolved);
    for(const raw of readFileSync(resolved, 'utf8').split(/\r?\n/)) {
      const line=raw.trim();
      if(!line || line.startsWith('#') || !line.includes('=')) continue;
      const eq=line.indexOf('=');
      const key=line.slice(0, eq).trim();
      if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
      let val=line.slice(eq+1).trim();
      if(((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) && val.length>=2) {
        val=val.slice(1,-1);
      }
      if(!(key in process.env)) process.env[key]=val;
    }
  }
}

export function resolveFalconSearchConfig(env=process.env) {
  const clientId=readSecret(env,'FALCON_SEARCH_CLIENT_ID');
  const clientSecret=readSecret(env,'FALCON_SEARCH_CLIENT_SECRET');
  if(!clientId && !clientSecret) return null;
  if(!clientId || !clientSecret) throw Error('Configure both FALCON_SEARCH_CLIENT_ID and FALCON_SEARCH_CLIENT_SECRET');
  return {
    clientId,
    clientSecret,
    baseUrl:(env.FALCON_BASE_URL ?? env.CS_BASE_URL ?? 'https://api.crowdstrike.com').trim(),
  };
}

export function resolveRuleDeployConfig(env=process.env) {
  const enabled=(env.FALCON_RULE_DEPLOYMENT_ENABLED ?? env.RULE_DEPLOYMENT_ENABLED ?? 'false').trim().toLowerCase()==='true';
  const clientId=readSecret(env,'FALCON_RULE_CLIENT_ID');
  const clientSecret=env.FALCON_RULE_CLIENT_SECRET || env.FALCON_RULE_CLIENT_SECRET_FILE
    ? readSecret(env,'FALCON_RULE_CLIENT_SECRET')
    : readSecret(env,'FALCON_RULE_SECRET');
  const rawMax=(env.RULE_MAX_NEW_DEPLOYMENTS_PER_DAY ?? env.MAX_RULE_DEPLOYMENTS_PER_RUN ?? '1').trim();
  const maxRules=Math.max(1, Number(rawMax) || 1);
  const appsRaw=env.MONITORED_APPLICATIONS ?? env.AUTHORIZED_APPLICATIONS ?? 'beh,chaos-game,upg,chaos-game-gitlab';
  const authorizedApps=new Set(appsRaw.split(',').map(s=>s.trim().toLowerCase()).filter(Boolean));
  return {
    enabled,
    clientId,
    clientSecret,
    baseUrl:(env.FALCON_BASE_URL ?? env.CS_BASE_URL ?? 'https://api.crowdstrike.com').trim(),
    maxRules,
    authorizedApps,
  };
}

export function resolveAgentToken(env=process.env) {
  return readSecret(env,'SOC_AGENT_TOKEN');
}

export function resolveAgentOrigin(env=process.env) {
  const raw=(env.SOC_AGENT_ORIGIN ?? '').trim();
  const origin=new URL(raw || 'http://agent:8081');
  if((origin.protocol!=='https:' && !(origin.protocol==='http:' && ['agent','127.0.0.1','localhost','[::1]'].includes(origin.hostname))) ||
    origin.username || origin.password || origin.search || origin.hash || origin.pathname!=='/') throw Error('Invalid agent origin');
  return origin;
}

export function resolveIngestPollSource(env=process.env) {
  const raw=(env.SOC_INGEST_POLL_URL ?? '').trim();
  if(!raw) return null;
  const url=new URL(raw);
  const local=['localhost','127.0.0.1','[::1]'].includes(url.hostname);
  if((url.protocol!=='https:' && !(local && url.protocol==='http:')) || url.username || url.password || url.hash)
    throw Error('Invalid HTTP poll endpoint');
  return {
    type:'http',
    tenant:(env.SOC_INGEST_POLL_TENANT ?? '').trim() || 'default',
    source:(env.SOC_INGEST_POLL_SOURCE ?? '').trim() || 'http-ingest',
    endpoint:url.href,
    token:readSecret(env,'SOC_INGEST_POLL_TOKEN'),
  };
}
