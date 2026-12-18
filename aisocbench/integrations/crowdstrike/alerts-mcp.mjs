// Read-only CrowdStrike Falcon alerts connector exposed as a loopback MCP tool for the investigation worker.
// It reads the unified Alerts API (EDR endpoint detections, NG-SIEM correlation detections, identity and
// other Falcon products) with an OAuth2 client that only needs the "Alerts: Read" scope. It never calls a
// write endpoint. Run `node alerts-mcp.mjs --check` to verify credentials and field mapping.
import {createServer} from 'node:http';
import {readFileSync} from 'node:fs';
import {timingSafeEqual} from 'node:crypto';
import {pathToFileURL} from 'node:url';
import {autoloadDotEnv} from '../../workers/config.mjs';

// Falcon API clouds: US-1, US-2, EU-1, US-GOV-1, US-GOV-2.
const CLOUDS = new Set(['api.crowdstrike.com', 'api.us-2.crowdstrike.com', 'api.eu-1.crowdstrike.com',
  'api.laggar.gcw.crowdstrike.com', 'api.us-gov-2.crowdstrike.mil']);
const TOOL = 'crowdstrike_alerts';
const PAGE = 100, PAGES = 2; // 200 alerts per tool call stays under the worker's 250-row page limit.
// Every Falcon request this connector can make. Anything else is refused before it leaves the process.
const READ_ONLY_CALLS = [['POST', /^\/oauth2\/token$/], ['GET', /^\/alerts\/queries\/alerts\/v2$/],
  ['POST', /^\/alerts\/entities\/alerts\/v2$/], ['GET', /^\/sensors\/entities\/datafeed\/v2$/],
  ['POST', /^\/sensors\/entities\/datafeed-actions\/v1\/\d{1,4}$/]];

export function secret(env, name) {
  const file = (env[name + '_FILE'] ?? '').trim();
  const value = (env[name] ?? '').trim();
  if (file && value) throw Error(`Configure one source for ${name}`);
  return file ? readFileSync(file, 'utf8').trim() : value;
}
// FALCON_* names match the official falcon-mcp server; CS_* names are the original ones and still work.
const cred = (env, name) => secret(env, 'FALCON_' + name) || secret(env, 'CS_' + name);
const plain = (env, ...names) => names.map(n => (env[n] ?? '').trim()).find(Boolean) ?? '';
function bounded(env, names, fallback, min, max) {
  const raw = plain(env, ...names), value = raw === '' ? fallback : Number(raw);
  if (!Number.isFinite(value) || value < min || value > max) throw Error(`${names[0]} must be ${min}-${max}`);
  return value;
}

export function settings(env = process.env) {
  if (plain(env, 'CROWDSTRIKE_READ_ONLY') && plain(env, 'CROWDSTRIKE_READ_ONLY').toLowerCase() !== 'true')
    throw Error('CROWDSTRIKE_READ_ONLY must stay true: this connector has no write operations');
  const base = new URL(plain(env, 'FALCON_BASE_URL', 'CS_BASE_URL') || 'https://api.crowdstrike.com');
  if (base.protocol !== 'https:' || !CLOUDS.has(base.hostname) || base.pathname !== '/' || base.search || base.username)
    throw Error('FALCON_BASE_URL must be a CrowdStrike API cloud origin, for example https://api.us-2.crowdstrike.com');
  const clientId = cred(env, 'CLIENT_ID'), clientSecret = cred(env, 'CLIENT_SECRET');
  const token = secret(env, 'CS_MCP_TOKEN');
  if (!clientId || !clientSecret) throw Error('Configure FALCON_CLIENT_ID and FALCON_CLIENT_SECRET (or their _FILE variants)');
  if (token.length < 32) throw Error('CS_MCP_TOKEN must be at least 32 characters');
  const memberCid = plain(env, 'FALCON_MEMBER_CID', 'CS_MEMBER_CID').toLowerCase();
  if (memberCid && !/^[0-9a-f]{32}(-[0-9a-f]{2})?$/.test(memberCid)) throw Error('FALCON_MEMBER_CID must be a 32-character CID');
  const lookback = bounded(env, ['CROWDSTRIKE_LOOKBACK_HOURS', 'CS_LOOKBACK_HOURS'], 24, 1, 720);
  const products = (env.CS_PRODUCTS || '').split(',').map(p => p.trim().toLowerCase()).filter(Boolean);
  if (products.some(p => !/^[a-z0-9_-]{2,20}$/.test(p))) throw Error('CS_PRODUCTS must be a comma list such as epp,ngsiem,xdr');
  const custom = (env.CS_ALERT_FILTER || '').trim();
  if (custom.length > 512 || /[\r\n]/.test(custom)) throw Error('CS_ALERT_FILTER must be a single FQL expression');
  const filter = [products.length ? `product:[${products.map(p => `'${p}'`).join(',')}]` : '', custom].filter(Boolean).join('+');
  const appId = plain(env, 'CROWDSTRIKE_EVENT_STREAM_APP_ID') || 'aisocbench';
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(appId)) throw Error('CROWDSTRIKE_EVENT_STREAM_APP_ID must be 1-32 letters, digits, _ or -');
  return {base: base.origin, clientId, clientSecret, memberCid, token, lookback, filter, port: Number(env.CS_MCP_PORT || 4181),
    timeoutMs: 1000 * bounded(env, ['CROWDSTRIKE_REQUEST_TIMEOUT_SECONDS'], 30, 5, 120),
    retries: bounded(env, ['CROWDSTRIKE_MAX_RETRIES'], 3, 0, 10),
    pollMs: 1000 * bounded(env, ['CROWDSTRIKE_POLL_INTERVAL_SECONDS'], 60, 10, 3600),
    stream: plain(env, 'CROWDSTRIKE_EVENT_STREAM_ENABLED').toLowerCase() === 'true', appId};
}

// Shared connection health, exposed on the authenticated /status endpoint. Never holds credentials or tokens.
export function newState() {
  return {startedAt: new Date().toISOString(), lastSuccessAt: null, lastErrorAt: null, lastError: null, tokenExpiresAt: null,
    rateLimit: {limit: null, remaining: null}, retries: 0, alertsRead: 0, cursor: null, lastApiReadAt: 0, pending: false,
    stream: {state: 'disabled', connectedAt: null, lastEventAt: null, events: 0, detections: 0, lastError: null, offset: null}};
}

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
function retryDelay(res, attempt, now) {
  const at = Number(res?.headers.get('x-ratelimit-retryafter')); // epoch seconds when the bucket refills
  const wait = Number.isFinite(at) && at > 0 ? at * 1000 - now : 1000 * 2 ** attempt;
  return Math.min(60_000, Math.max(250, wait));
}

export function falcon(config, fetchImpl = fetch, state = newState(), sleep = pause) {
  let bearer = '', expiry = 0;
  const timeoutMs = config.timeoutMs ?? 30_000, retries = config.retries ?? 3;
  async function request(url, init, label) {
    const target = new URL(url, config.base);
    const method = (init.method ?? 'GET').toUpperCase();
    if (target.origin !== config.base || !READ_ONLY_CALLS.some(([m, p]) => m === method && p.test(target.pathname)))
      throw Error(`Blocked non-read-only Falcon call ${method} ${target.pathname}`);
    for (let attempt = 0; ; attempt++) {
      let res;
      try {
        res = await fetchImpl(target.href, {...init, method, redirect: 'error', signal: AbortSignal.timeout(timeoutMs)});
      } catch (error) {
        if (attempt >= retries) throw Error(`${label} unreachable: ${error.cause?.code ?? error.name}`);
        state.retries++; await sleep(retryDelay(null, attempt, Date.now())); continue;
      }
      const limit = res.headers.get('x-ratelimit-limit'), remaining = res.headers.get('x-ratelimit-remaining');
      if (remaining != null) state.rateLimit = {limit: Number(limit) || null, remaining: Number(remaining)};
      if ((res.status === 429 || res.status >= 500) && attempt < retries) {
        state.retries++; await sleep(retryDelay(res, attempt, Date.now())); continue;
      }
      return res;
    }
  }
  async function authenticate() {
    const body = new URLSearchParams({client_id: config.clientId, client_secret: config.clientSecret});
    if (config.memberCid) body.set('member_cid', config.memberCid);
    const res = await request('/oauth2/token', {method: 'POST', body,
      headers: {'content-type': 'application/x-www-form-urlencoded', accept: 'application/json'}}, 'Falcon authentication');
    if (!res.ok) throw Error(`Falcon authentication failed (${res.status})`);
    const data = await res.json();
    if (typeof data.access_token !== 'string') throw Error('Falcon authentication returned no token');
    bearer = data.access_token; expiry = Date.now() + 1000 * Number(data.expires_in || 1799);
    state.tokenExpiresAt = new Date(expiry).toISOString();
  }
  async function call(path, init = {}) {
    for (let renewed = false; ; renewed = true) {
      if (!bearer || Date.now() > expiry - 60_000) await authenticate();
      const res = await request(path, {...init, headers: {accept: 'application/json', authorization: 'Bearer ' + bearer,
        ...(init.headers ?? {})}}, 'Falcon API');
      if (res.status === 401) { bearer = ''; if (!renewed) continue; }
      if (!res.ok) throw Error(`Falcon API ${path.split('?')[0]} failed (${res.status})`);
      return res.json();
    }
  }
  return {call, authenticate, state};
}

const SEVERITY_NAMES = {critical: 'critical', high: 'high', medium: 'medium', low: 'low', informational: 'low', info: 'low'};
export function severity(alert) {
  const named = SEVERITY_NAMES[String(alert.severity_name ?? '').toLowerCase()];
  if (named) return named;
  const score = Number(alert.severity);
  if (!Number.isFinite(score)) return 'medium';
  return score >= 80 ? 'critical' : score >= 60 ? 'high' : score >= 40 ? 'medium' : 'low';
}

const str = (value, max) => typeof value === 'string' && value.trim() ? value.trim().slice(0, max) : undefined;
const first = (max, ...values) => {
  for (const v of values.flat()) { const s = str(v, max); if (s) return s; }
  return undefined;
};
const list = value => Array.isArray(value) ? value : value == null ? [] : [value];

// Falcon "product" values seen on the unified Alerts API, with a readable label for analysts.
export const PRODUCTS = {
  epp: 'Falcon EDR (endpoint)', ngsiem: 'Falcon Next-Gen SIEM', xdr: 'Falcon Insight XDR', idp: 'Falcon Identity Protection',
  thirdparty: 'Third-party detection via Falcon', overwatch: 'Falcon OverWatch', cwpp: 'Falcon Cloud Workload Protection',
  mobile: 'Falcon for Mobile', fcs: 'Falcon Cloud Security', ods: 'Falcon on-demand scan', dspm: 'Falcon Data Security',
};

export function normalize(alert) {
  const device = alert.device ?? {};
  const product = (str(alert.product, 40) ?? str(alert.type, 40) ?? 'falcon').toLowerCase();
  // Endpoint products carry device.hostname; NG-SIEM, XDR and third-party detections carry host/user arrays;
  // identity detections carry source/target endpoints and accounts.
  const host = first(200, device.hostname, alert.hostname, alert.host_names, alert.source_hosts, alert.source_endpoint_host_name,
    alert.source_endpoint_host_names, alert.target_endpoint_host_name, alert.host_name);
  const user = first(200, alert.user_name, alert.user_names, alert.source_account_name, alert.source_account_upn,
    alert.target_account_name, alert.user_principal);
  const ip = first(64, device.external_ip, device.local_ip, alert.local_ip, alert.source_endpoint_address_ip4,
    alert.source_endpoint_ip_address, alert.source_ips, alert.ip_address);
  const entity = host ?? user ?? ip ?? str(device.device_id, 200) ?? str(alert.agent_id, 200) ?? 'unknown-entity';
  const rule = str(alert.pattern_id != null ? String(alert.pattern_id) : undefined, 128) ?? first(128, alert.rule_name,
    alert.name, alert.display_name, alert.scenario) ?? product;
  const mitre = list(alert.mitre_attack);
  const techniques = [alert.technique_id, ...mitre.map(m => m?.technique_id), ...list(alert.technique_ids)]
    .filter(t => typeof t === 'string' && /^T\d{4}(\.\d{3})?$/.test(t));
  const tactics = [alert.tactic, ...mitre.map(m => m?.tactic)].filter(t => typeof t === 'string' && t.trim());
  const techniqueNames = [alert.technique, ...mitre.map(m => m?.technique)].filter(t => typeof t === 'string' && t.trim());
  const vendors = [...new Set([...list(alert.source_products), ...list(alert.source_vendors)].filter(v => typeof v === 'string'))];
  const parent = alert.parent_details ?? {};
  const parts = [
    str(alert.description, 900),
    tactics.length || techniqueNames.length ? `Tactic/technique: ${[...new Set(tactics)].concat([...new Set(techniqueNames)]).slice(0, 6).join(' / ')}` : '',
    str(alert.cmdline, 400) ? 'Command line: ' + str(alert.cmdline, 400) : '',
    str(parent.cmdline, 300) ? 'Parent command line: ' + str(parent.cmdline, 300) : '',
    str(alert.filename, 200) ? 'File: ' + str(alert.filename, 200) : '',
    str(alert.filepath, 300) ? 'Path: ' + str(alert.filepath, 300) : '',
    str(alert.sha256, 64) ? 'SHA256: ' + str(alert.sha256, 64) : '',
    host ? 'Host: ' + host : '',
    user ? 'User: ' + user : '',
    ip ? 'IP: ' + ip : '',
    str(device.platform_name, 40) ? 'Platform: ' + device.platform_name : '',
    vendors.length ? 'Reported by: ' + vendors.slice(0, 4).join(', ') : '',
    'Falcon product: ' + (PRODUCTS[product] ?? product),
  ].filter(Boolean);
  const observed = Date.parse(alert.created_timestamp ?? alert.timestamp ?? alert.start_time ?? '');
  const agentId = first(128, device.device_id, alert.agent_id, alert.device_id);
  const hostGroups = [...new Set([
    ...list(device.groups),
    ...list(alert.host_groups),
    ...list(device.host_groups),
  ].filter(g => typeof g === 'string' && g.trim()).map(g => g.trim().slice(0, 128)))].slice(0, 32);
  const tags = [...new Set([
    ...list(device.tags),
    ...list(alert.tags),
    ...list(device.site_name),
    ...list(device.ou),
  ].filter(t => typeof t === 'string' && t.trim()).map(t => t.trim().slice(0, 128)))].slice(0, 32);
  const ips = [...new Set([
    ...list(device.local_ip),
    ...list(device.external_ip),
    ...list(alert.local_ip),
    ...list(alert.source_endpoint_address_ip4),
    ...list(alert.source_endpoint_ip_address),
    ...list(alert.source_ips),
    ...list(alert.ip_address),
  ].filter(v => typeof v === 'string' && v.trim()).map(v => v.trim().slice(0, 64)))].slice(0, 16);
  const sourceProducts = [...new Set([
    product,
    ...vendors,
  ].filter(v => typeof v === 'string' && v.trim()).map(v => v.trim().slice(0, 128)))].slice(0, 16);
  const applicationId = first(64, alert.application_id, alert.applicationId, alert.endpoint_id, alert.endpointId);
  const cloudAccountId = first(128, alert.cloud_account_id, alert.aws_account_id, alert.azure_subscription_id, device.service_provider_account_id);
  const cloudResourceId = first(200, alert.cloud_resource_id, alert.resource_id, device.instance_id);
  return {
    externalId: String(alert.composite_id ?? alert.id ?? '').slice(0, 160),
    title: first(180, alert.display_name, alert.name, alert.scenario) ?? 'CrowdStrike alert',
    entity, rule, severity: severity(alert), detail: parts.join('\n').slice(0, 2000),
    observedAt: Number.isFinite(observed) ? Math.floor(observed / 1000) : undefined,
    techniques: [...new Set(techniques)].slice(0, 16),
    ...(agentId ? {agentId} : {}),
    ...(host ? {hostname: host} : {}),
    ...(ips.length ? {ips} : {}),
    ...(hostGroups.length ? {hostGroups} : {}),
    ...(tags.length ? {tags} : {}),
    ...(sourceProducts.length ? {sourceProducts} : {}),
    ...(applicationId ? {applicationId} : {}),
    ...(cloudAccountId ? {cloudAccountId} : {}),
    ...(cloudResourceId ? {cloudResourceId} : {}),
  };
}

// Cursor: the newest created_timestamp read so far, or "<timestamp>#<offset>" when more than one call's worth of
// alerts share that exact timestamp. Re-reading the boundary alert is harmless: the worker dedupes by composite_id.
export function parseCursor(cursor, fallback) {
  const [time, skip] = typeof cursor === 'string' ? cursor.split('#') : [];
  return !time || Number.isNaN(Date.parse(time)) ? {since: fallback, offset: 0}
    : {since: time, offset: /^\d{1,5}$/.test(skip ?? '') ? Number(skip) : 0};
}

export async function readAlerts(client, config, cursor, now = Date.now(), stats = undefined) {
  const {since, offset} = parseCursor(cursor, new Date(now - config.lookback * 3600_000).toISOString());
  const fql = [`created_timestamp:>='${since}'`, config.filter].filter(Boolean).join('+');
  const ids = [];
  for (let p = 0; p < PAGES; p++) {
    const query = new URLSearchParams({filter: fql, sort: 'created_timestamp.asc', limit: String(PAGE), offset: String(offset + p * PAGE)});
    const batch = (await client.call('/alerts/queries/alerts/v2?' + query)).resources ?? [];
    ids.push(...batch);
    if (batch.length < PAGE) break;
  }
  if (!ids.length) return {items: [], cursor: offset ? `${since}#${offset}` : since};
  const alerts = (await client.call('/alerts/entities/alerts/v2', {method: 'POST',
    headers: {'content-type': 'application/json'}, body: JSON.stringify({composite_ids: ids})})).resources ?? [];
  const items = alerts.map(normalize).filter(a => a.externalId && a.observedAt);
  if (stats) for (const a of alerts) { const p = String(a.product ?? a.type ?? 'falcon').toLowerCase(); stats[p] = (stats[p] ?? 0) + 1; }
  const newest = alerts.map(a => a.created_timestamp).filter(t => typeof t === 'string').sort().at(-1) ?? since;
  const stuck = newest === since && ids.length === PAGE * PAGES;
  return {items, cursor: stuck ? `${since}#${offset + ids.length}` : newest};
}

// Event Streams: a low-latency trigger only. A detection event marks the next tool call as due; the alert itself is
// still read from the Alerts API so the persisted cursor stays the single source of truth after any restart.
const FEED_HOST = /^[a-z0-9.-]+\.crowdstrike\.(com|mil)$/;
export async function streamDetections(client, config, state, signal, fetchImpl = fetch, sleep = pause) {
  const s = state.stream;
  for (let failures = 0; !signal.aborted;) {
    let timer;
    try {
      const data = await client.call('/sensors/entities/datafeed/v2?' + new URLSearchParams({appId: config.appId, format: 'json'}));
      const feed = data.resources?.[0];
      if (!feed) throw Error('No event stream available: grant "Event streams: Read" and check licensing');
      const url = new URL(feed.dataFeedURL), refresh = new URL(feed.refreshActiveSessionURL);
      if (url.protocol !== 'https:' || !FEED_HOST.test(url.hostname) || refresh.origin !== config.base)
        throw Error('Event stream returned an unexpected endpoint');
      if (s.offset != null) url.searchParams.set('offset', String(s.offset));
      const res = await fetchImpl(url.href, {redirect: 'error', signal,
        headers: {accept: 'application/json', authorization: 'Token ' + feed.sessionToken?.token}});
      if (!res.ok || !res.body) throw Error(`Event stream connection failed (${res.status})`);
      const every = Math.max(60, Math.min(1500, Number(feed.refreshActiveSessionInterval || 1800) - 300)) * 1000;
      timer = setInterval(() => client.call(refresh.pathname + refresh.search, {method: 'POST',
        headers: {'content-type': 'application/json'}, body: '{}'}).catch(error => { s.lastError = error.message; }), every);
      Object.assign(s, {state: 'connected', connectedAt: new Date().toISOString(), lastError: null});
      failures = 0;
      let buffer = '';
      for await (const chunk of res.body.pipeThrough(new TextDecoderStream())) {
        buffer += chunk;
        const lines = buffer.split('\n'); buffer = lines.pop();
        if (buffer.length > 4_000_000) throw Error('Event stream line too long');
        for (const line of lines) {
          if (!line.trim()) continue;
          let event; try { event = JSON.parse(line); } catch { continue; }
          const meta = event.metadata ?? {};
          if (Number.isSafeInteger(meta.offset)) s.offset = meta.offset + 1;
          s.events++; s.lastEventAt = new Date().toISOString();
          if (/Detection/i.test(String(meta.eventType ?? ''))) { s.detections++; state.pending = true; }
        }
      }
      throw Error('Event stream closed by the server');
    } catch (error) {
      if (signal.aborted) break;
      Object.assign(s, {state: 'reconnecting', lastError: error.message});
      console.error(JSON.stringify({event: 'crowdstrike_stream_error', reason: error.message}));
      await sleep(Math.min(300_000, 5000 * 2 ** Math.min(6, failures++)));
    } finally { clearInterval(timer); }
  }
  s.state = 'stopped';
}

// Reads alerts for one tool call. With a connected event stream, the Alerts API is only queried when a detection event
// arrived or the safety-net interval elapsed; otherwise the call is answered locally with no new items.
export async function pollOnce(client, config, state, cursor, now = Date.now()) {
  const idle = config.stream && state.stream.state === 'connected' && !state.pending && cursor &&
    now - state.lastApiReadAt < config.pollMs;
  if (idle) return {items: [], cursor};
  state.pending = false;
  try {
    const page = await readAlerts(client, config, cursor, now);
    Object.assign(state, {lastSuccessAt: new Date(now).toISOString(), lastApiReadAt: now, cursor: page.cursor});
    state.alertsRead += page.items.length;
    return page;
  } catch (error) {
    Object.assign(state, {lastErrorAt: new Date(now).toISOString(), lastError: error.message});
    throw error;
  }
}

export async function probe(client, config) {
  try { await client.authenticate(); } catch (error) { return {ok: false, step: 'authentication', reason: error.message}; }
  try {
    await client.call('/alerts/queries/alerts/v2?' + new URLSearchParams({limit: '1', ...(config.filter ? {filter: config.filter} : {})}));
    return {ok: true, step: 'alert_query'};
  } catch (error) { return {ok: false, step: 'alert_query', reason: error.message}; }
}

export function status(config, state) {
  return {cloud: config.base, memberCid: Boolean(config.memberCid), readOnly: true, lookbackHours: config.lookback,
    pollIntervalSeconds: config.pollMs / 1000, filter: config.filter || null,
    api: {lastSuccessAt: state.lastSuccessAt, lastErrorAt: state.lastErrorAt, lastError: state.lastError,
      tokenValidUntil: state.tokenExpiresAt, rateLimit: state.rateLimit, retries: state.retries, alertsRead: state.alertsRead,
      cursor: state.cursor},
    eventStream: {enabled: config.stream, ...state.stream, offset: undefined}, startedAt: state.startedAt};
}

function authorized(header, token) {
  const supplied = Buffer.from(String(header ?? ''));
  const expected = Buffer.from('Bearer ' + token);
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

export function server(config, client, state = client.state ?? newState()) {
  const tool = {name: TOOL, title: 'CrowdStrike Falcon alerts',
    description: 'Read Falcon alerts (EDR, NG-SIEM and other products) created at or after the cursor timestamp.',
    inputSchema: {type: 'object', additionalProperties: false, properties: {cursor: {type: 'string', maxLength: 64}}},
    annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true}};
  return createServer(async (req, res) => {
    if (req.url === '/health' && req.method === 'GET')
      return res.writeHead(200, {'content-type': 'application/json'}).end('{"status":"available"}');
    if (req.url === '/status' || req.url === '/status?probe=1') {
      if (req.method !== 'GET') return res.writeHead(405).end();
      if (!authorized(req.headers.authorization, config.token)) return res.writeHead(401).end();
      const body = {...status(config, state), ...(req.url.endsWith('probe=1') ? {probe: await probe(client, config)} : {})};
      return res.writeHead(200, {'content-type': 'application/json', 'cache-control': 'no-store'}).end(JSON.stringify(body));
    }
    if (req.url !== '/mcp') return res.writeHead(404).end();
    if (req.method !== 'POST') return res.writeHead(405).end();
    if (!authorized(req.headers.authorization, config.token)) return res.writeHead(401).end();
    let size = 0; const chunks = [];
    for await (const chunk of req) { size += chunk.length; if (size > 65536) return res.writeHead(413).end(); chunks.push(chunk); }
    let body;
    try { body = JSON.parse(Buffer.concat(chunks)); } catch { return res.writeHead(400).end(); }
    const send = payload => res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({jsonrpc: '2.0', id: body.id, ...payload}));
    if (body.method === 'initialize') return send({result: {protocolVersion: body.params?.protocolVersion ?? '2025-11-25',
      capabilities: {tools: {}}, serverInfo: {name: 'crowdstrike-alerts-readonly', version: '1.0.0'}}});
    if (typeof body.method === 'string' && body.method.startsWith('notifications/')) return res.writeHead(202).end();
    if (body.method === 'tools/list') return send({result: {tools: [tool]}});
    if (body.method === 'tools/call' && body.params?.name === TOOL) {
      try {
        const page = await pollOnce(client, config, state, body.params.arguments?.cursor);
        return send({result: {content: [{type: 'text', text: JSON.stringify(page)}], structuredContent: page}});
      } catch (error) {
        console.error(JSON.stringify({event: 'crowdstrike_read_failed', reason: error.message}));
        return send({result: {isError: true, content: [{type: 'text', text: 'CrowdStrike read failed.'}]}});
      }
    }
    return send({error: {code: -32601, message: 'Unknown method'}});
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  autoloadDotEnv();
  let config;
  try { config = settings(); } catch (error) {
    console.log(JSON.stringify({ok: false, failedStep: 'configuration', reason: error.message}, null, 2));
    process.exit(2);
  }
  const client = falcon(config);
  if (process.argv.includes('--check')) {
    const byProduct = {};
    try {
      const page = await readAlerts(client, config, undefined, Date.now(), byProduct);
      console.log(JSON.stringify({ok: true, cloud: config.base, authentication: 'ok', alertQuery: 'ok',
        lookbackHours: config.lookback, filter: config.filter || null, alertsInLookback: page.items.length,
        byProduct, sample: page.items[0] ? {title: page.items[0].title, severity: page.items[0].severity,
          entity: page.items[0].entity, rule: page.items[0].rule, techniques: page.items[0].techniques} : null}, null, 2));
    } catch (error) {
      const failedStep = /authentication/i.test(error.message) ? 'authentication'
        : /unreachable|fetch failed|timeout|ENOTFOUND|ECONN/i.test(error.message + (error.cause?.code ?? '')) ? 'network' : 'alert query';
      console.log(JSON.stringify({ok: false, cloud: config.base, failedStep, reason: error.message,
        hint: failedStep === 'authentication' ? 'Check FALCON_CLIENT_ID / FALCON_CLIENT_SECRET, FALCON_MEMBER_CID (MSSP only) and that FALCON_BASE_URL is your cloud.'
          : failedStep === 'network' ? 'This machine could not reach ' + config.base + ' (proxy, firewall or wrong cloud).'
          : 'Check the API client has the Alerts: Read scope and that CS_ALERT_FILTER / CS_PRODUCTS are valid FQL.'}, null, 2));
      process.exitCode = 1;
    }
  } else {
    const stop = new AbortController();
    for (const sig of ['SIGINT', 'SIGTERM']) process.once(sig, () => { stop.abort(); process.exit(0); });
    if (config.stream) streamDetections(client, config, client.state, stop.signal);
    server(config, client).listen(config.port, '127.0.0.1', () =>
      console.log(JSON.stringify({event: 'crowdstrike_mcp_listening', port: config.port, cloud: config.base, eventStream: config.stream})));
  }
}
