// CrowdStrike Falcon context for the L1/L2/L3 investigation stages, read from the official falcon-mcp server, plus
// connection health for the CrowdStrike integration. Only the read-only tools below are ever called, whatever the
// server lists. Falcon context is the same telemetry as the alert: it is stored as falcon_* evidence and can never
// become independent verification (only a separately bound verify source can write that).
import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {openMcpSession} from './transport.mjs';

// Module tools passed to falcon-mcp --tools (the server rejects unknown names, so core tools are not listed here).
export const FALCON_TOOLS = Object.freeze(['falcon_search_hosts', 'falcon_get_detection_details', 'falcon_search_detections',
  'falcon_search_indicators', 'falcon_search_vulnerabilities']);
// Always-registered falcon-mcp core tool used by Test Connection; annotated read-only by the server.
const CONNECTIVITY = 'falcon_check_connectivity';

const PATTERNS = {host: /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/, sha256: /^[a-f0-9]{64}$/, aid: /^[a-f0-9]{32}$/,
  ip: /^(?:\d{1,3}\.){3}\d{1,3}$/, composite: /^[A-Za-z0-9:_-]{10,200}$/};
// Values reach FQL only after matching a strict pattern, so quotes and operators cannot be injected.
const safe = (kind, value) => typeof value === 'string' && PATTERNS[kind].test(value.trim()) ? value.trim() : undefined;
const line = (detail, label) => detail.match(new RegExp('^' + label + ': (.+)$', 'm'))?.[1]?.trim();

export function caseFacts(c, alert, evidence, isFalconSource) {
  const text = evidence.filter(e => e.kind === 'alert').map(e => e.detail ?? '').join('\n');
  return {
    host: safe('host', line(text, 'Host') ?? c.entity),
    sha256: safe('sha256', line(text, 'SHA256')?.toLowerCase()),
    ip: safe('ip', line(text, 'IP')),
    composite: isFalconSource ? safe('composite', alert?.external_id) : undefined,
  };
}

const get = (row, path) => path.split('.').reduce((v, k) => v && typeof v === 'object' ? v[k] : undefined, row);
function fields(row, paths, max = 160) {
  return paths.map(p => {
    let v = get(row, p);
    if (Array.isArray(v)) v = v.filter(x => typeof x !== 'object').slice(0, 6).join(', ');
    return v === undefined || v === null || v === '' || typeof v === 'object' ? '' : `${p}=${String(v).slice(0, max)}`;
  }).filter(Boolean).join('; ');
}
const HOST = ['hostname', 'device_id', 'platform_name', 'os_version', 'product_type_desc', 'status', 'last_seen', 'first_seen',
  'agent_version', 'local_ip', 'external_ip', 'ou', 'site_name', 'tags', 'reduced_functionality_mode'];
const DETECTION = ['display_name', 'severity_name', 'status', 'tactic', 'technique', 'technique_id', 'filename', 'filepath', 'cmdline',
  'sha256', 'user_name', 'parent_details.filename', 'parent_details.cmdline', 'grandparent_details.cmdline',
  'pattern_disposition_description', 'created_timestamp'];
const BRIEF = ['created_timestamp', 'severity_name', 'display_name', 'device.hostname', 'filename', 'cmdline', 'status'];
const INDICATOR = ['indicator', 'type', 'malicious_confidence', 'actors', 'malware_families', 'kill_chains', 'threat_types',
  'published_date', 'last_updated'];
const VULN = ['cve.id', 'cve.severity', 'cve.base_score', 'cve.exploit_status', 'status', 'apps.0.product_name_version'];
const list = (rows, paths, n) => rows.slice(0, n).map((r, i) => `(${i + 1}) ${fields(r, paths, 120)}`).join(' | ');

// Tool calls per stage. L1 looks at the host and the alert record, L2 adds host history (process lineage across
// detections) and IOC intelligence, L3 adds fleet-wide prevalence of the file hash and the host's open vulnerabilities.
export function plan(stage, facts) {
  const steps = [];
  const add = (kind, tool, args, render) => steps.push({kind, tool, args, render});
  if (facts.host) add('falcon_host', 'falcon_search_hosts', {filter: `hostname:'${facts.host}'`, limit: 1},
    rows => rows.length ? 'Falcon host record: ' + fields(rows[0], HOST) : `Falcon has no host named ${facts.host}.`);
  if (facts.composite) add('falcon_detection', 'falcon_get_detection_details', {ids: [facts.composite]},
    rows => rows.length ? 'Falcon alert record: ' + fields(rows[0], DETECTION, 300) : '');
  if (stage === 'deep' || stage === 'advanced') {
    if (facts.host) add('falcon_host_detections', 'falcon_search_detections',
      {filter: `device.hostname:'${facts.host}'`, limit: 10, sort: 'created_timestamp.desc'},
      rows => `Falcon detections on ${facts.host} (latest ${Math.min(rows.length, 10)}): ` + (list(rows, BRIEF, 10) || 'none'));
    const ioc = facts.sha256 ?? facts.ip;
    if (ioc) add('falcon_intel', 'falcon_search_indicators', {filter: `indicator:'${ioc}'`, limit: 5},
      rows => `Falcon Intelligence for ${ioc}: ` + (list(rows, INDICATOR, 5) || 'no published indicator'));
  }
  if (stage === 'advanced') {
    if (facts.sha256) add('falcon_hash_prevalence', 'falcon_search_detections',
      {filter: `sha256:'${facts.sha256}'`, limit: 20, sort: 'created_timestamp.desc'},
      rows => `Falcon detections fleet-wide with SHA256 ${facts.sha256}: ${rows.length} (hosts: ` +
        ([...new Set(rows.map(r => get(r, 'device.hostname')).filter(Boolean))].slice(0, 10).join(', ') || 'none') + ').');
    add('falcon_vulnerabilities', 'falcon_search_vulnerabilities', null,
      rows => 'Open Spotlight vulnerabilities on the host: ' + (list(rows, VULN, 10) || 'none'));
  }
  return steps;
}

function readKey(binding) {
  return binding.apiKeyFile ? readFileSync(binding.apiKeyFile, 'utf8').trim() : '';
}
// falcon-mcp search tools return {results, pagination}; detail tools return the records (one text block each).
export function unwrap(out) {
  const blocks = (Array.isArray(out) ? out : [out]).filter(r => r && typeof r === 'object');
  return blocks.flatMap(b => !Array.isArray(b) && Array.isArray(b.results) ? b.results : [b]).flat()
    .filter(r => r && typeof r === 'object');
}
// falcon-mcp reports Falcon API errors as an {error, details} payload rather than an MCP error.
const failure = rows => rows.find(r => r && typeof r === 'object' && !Array.isArray(r) && typeof r.error === 'string');

export async function gatherContext(binding, stage, facts, signal, now, open = openMcpSession) {
  const steps = plan(stage, facts);
  if (!steps.length) return {records: [], gaps: []};
  const records = [], gaps = [];
  await open(binding.endpoint, undefined, signal, async (inventory, call) => {
    const allowed = new Set(inventory.filter(t => FALCON_TOOLS.includes(t.name) && !t.blocked).map(t => t.name));
    let aid;
    for (const step of steps) {
      if (step.kind === 'falcon_vulnerabilities') {
        if (!aid) continue;
        step.args = {filter: `aid:'${aid}'+status:'open'`, limit: 10};
      }
      if (!allowed.has(step.tool)) { gaps.push(`${step.tool} is not available on the Falcon MCP server`); continue; }
      try {
        const out = await call(step.tool, step.args, {multi: true});
        const rows = unwrap(out);
        const err = failure(rows);
        if (err) { gaps.push(`${step.tool}: ${String(err.error).slice(0, 160)}`); continue; }
        if (step.kind === 'falcon_host') aid = safe('aid', rows[0]?.device_id);
        const detail = step.render(rows);
        if (detail) records.push({id: randomUUID(), kind: step.kind, detail: detail.slice(0, 1000), observed_at: now, falcon: true});
      } catch (error) { gaps.push(`${step.tool}: ${error.code ?? 'failed'}`); }
    }
  }, {apiKey: readKey(binding), timeoutMs: 60_000});
  return {records, gaps};
}

// Connection health: the alerts connector's /status (optionally a live probe) and the Falcon MCP tool catalogue.
export async function crowdstrikeStatus(source, probe, signal, open = openMcpSession, fetchImpl = fetch) {
  const out = {reportedAt: new Date().toISOString(), tenant: source.tenant, source: source.source, api: null, mcp: null};
  try {
    const token = source.tokenFile ? readFileSync(source.tokenFile, 'utf8').trim() : '';
    const url = new URL('/status' + (probe ? '?probe=1' : ''), source.endpoint);
    const res = await fetchImpl(url, {headers: {authorization: 'Bearer ' + token}, redirect: 'error',
      signal: AbortSignal.any([signal, AbortSignal.timeout(probe ? 60_000 : 5000)])});
    out.api = res.ok ? {reachable: true, ...await res.json()} : {reachable: false, error: `connector returned ${res.status}`};
  } catch (error) {
    const code = error.cause?.code ?? error.cause?.errors?.[0]?.code ?? error.name;
    out.api = {reachable: false, error: 'connector unreachable: ' + code};
  }
  if (!source.context) { out.mcp = {enabled: false}; return out; }
  try {
    out.mcp = await open(source.context.endpoint, undefined, signal, async (inventory, call) => {
      const tools = FALCON_TOOLS.map(name => {
        const t = inventory.find(x => x.name === name);
        return {name, state: !t ? 'missing' : t.blocked ? 'blocked_not_read_only' : 'available'};
      });
      const writable = inventory.filter(t => !t.readOnly).map(t => t.name).slice(0, 20);
      let connected = null;
      if (probe && inventory.some(t => t.name === CONNECTIVITY && !t.blocked)) {
        const [r] = [await call(CONNECTIVITY, {}, {multi: true})].flat();
        connected = r?.connected === true;
      }
      return {enabled: true, reachable: true, tools, writableToolsExposed: writable, falconConnected: connected};
    }, {apiKey: readKey(source.context), timeoutMs: probe ? 60_000 : 15_000});
  } catch (error) { out.mcp = {enabled: true, reachable: false, error: 'Falcon MCP unavailable: ' + (error.code ?? error.name)}; }
  return out;
}

export const isFalcon = source => source.telemetry === 'crowdstrike' || source.source === 'crowdstrike';

// Publishes health every minute and answers Test Connection requests queued by the backend.
export async function serviceCrowdstrike(db, sources, now, signal, state, check = crowdstrikeStatus) {
  const bound = sources.filter(isFalcon);
  const pending = db.prepare("SELECT tenant_id,id FROM integration_tests WHERE integration='crowdstrike' AND completed_at IS NULL").all();
  for (const test of pending) {
    const source = bound.find(s => s.tenant === test.tenant_id);
    const result = source ? await check(source, true, signal)
      : {reportedAt: new Date().toISOString(), error: 'CrowdStrike is not configured for this tenant.'};
    const ok = Boolean(result.api?.probe?.ok) && (!result.mcp?.enabled || result.mcp.falconConnected === true);
    db.prepare('UPDATE integration_tests SET completed_at=?,ok=?,result=? WHERE tenant_id=? AND id=?')
      .run(Math.floor(Date.now() / 1000), Number(ok), JSON.stringify(result), test.tenant_id, test.id);
    if (source) state.next = 0;
  }
  if (now < (state.next ?? 0)) return;
  state.next = now + 60;
  const upsert = db.prepare(`INSERT INTO integration_status VALUES (?,?,?,?) ON CONFLICT(tenant_id,integration)
    DO UPDATE SET status=excluded.status,reported_at=excluded.reported_at`);
  for (const source of bound) upsert.run(source.tenant, 'crowdstrike', JSON.stringify(await check(source, false, signal)), now);
}
