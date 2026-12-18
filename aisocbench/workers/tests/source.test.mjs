import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {createServer} from 'node:http';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {field, page, readHttp, validateSources} from '../source.mjs';

const baseEntry = {
  tenant: 'alpha',
  source: 'siem',
  endpoint: 'https://siem.example/mcp',
  tool: 'list_alerts',
};

test('validateSources enforces origin, closure policy, verification separation, and uniqueness', () => {
  assert.throws(() => validateSources([{...baseEntry, endpoint: 'http://siem.example/mcp'}]), /Invalid read-tool binding/);
  assert.throws(() => validateSources([{...baseEntry, allowClosureFor: ['r1'], allowFalsePositiveFor: ['r2']}]), /False positive closure/);
  assert.throws(() => validateSources([{...baseEntry, verify: {source: 'siem', endpoint: 'https://verify.example/mcp', tool: 'verify'}}]), /distinct source and endpoint origin/);
  assert.throws(() => validateSources([{...baseEntry, verify: {source: 'idp', endpoint: 'https://siem.example/other', tool: 'verify'}}]), /distinct source and endpoint origin/);
  assert.throws(() => validateSources([baseEntry, baseEntry]), /Invalid or repeated tenant\/source/);

  const valid = validateSources([{
    ...baseEntry,
    allowClosureFor: ['r1'],
    allowFalsePositiveFor: ['r1'],
    verify: {source: 'idp', endpoint: 'https://idp.example/mcp', tool: 'check_user'},
  }]);
  assert.equal(valid.length, 1);
  assert.equal(valid[0].verify.source, 'idp');
});

test('field reads own nested properties and ignores prototype chain', () => {
  const row = {nested: {id: 'a-1'}};
  assert.equal(field(row, 'nested.id'), 'a-1');
  assert.equal(field(row, 'constructor'), undefined);
  assert.equal(field(row, 'nested.toString'), undefined);
});

test('page validates alert time bounds, severity, and redacts tokens', () => {
  const now = 1_700_000_000;
  const validRow = {
    externalId: 'ext-1',
    title: 'Alert',
    entity: 'user@example.test',
    rule: 'r1',
    detail: 'Authorization Bearer secretToken123456',
    severity: 'HIGH',
    observedAt: now - 5,
    techniques: ['t1078', 'invalid', 'T1078'],
  };
  const parsed = page({}, {items: [validRow], cursor: 'next'}, now);
  assert.equal(parsed.cursor, 'next');
  assert.equal(parsed.alerts[0].severity, 'high');
  assert.equal(parsed.alerts[0].detail, 'Authorization [redacted]');
  assert.deepEqual(parsed.alerts[0].techniques, ['T1078']);

  assert.throws(() => page({}, {items: [{...validRow, observedAt: now + 61}]}, now), /Invalid alert time or severity/);
  assert.throws(() => page({}, {items: [{...validRow, observedAt: 0}]}, now), /Invalid alert time or severity/);
  assert.throws(() => page({}, {items: [{...validRow, severity: 'urgent'}]}, now), /Invalid alert time or severity/);
  assert.throws(() => page({}, {items: [{...validRow, title: '   '}]}, now), /Invalid mapped field/);
  assert.throws(() => page({}, {items: [validRow], cursor: 'c'.repeat(513)}, now), /Invalid page/);
});

test('validateSources accepts HTTP sources without tool and rejects invalid HTTP bindings', () => {
  const [httpSource] = validateSources([{
    type: 'http',
    tenant: 'alpha',
    source: 'waf-logs',
    endpoint: 'https://ingest.example/events?stream=waf',
  }]);
  assert.equal(httpSource.type, 'http');
  assert.equal(httpSource.endpoint, 'https://ingest.example/events?stream=waf');

  assert.throws(() => validateSources([{type: 'http', tenant: 'alpha', source: 'waf', endpoint: 'http://remote.example/events'}]), /Invalid HTTP source binding/);
  assert.throws(() => validateSources([{type: 'http', tenant: 'alpha', source: 'waf', endpoint: 'https://u:p@ingest.example/events'}]), /Invalid HTTP source binding/);
  assert.throws(() => validateSources([{type: 'ftp', tenant: 'alpha', source: 'waf', endpoint: 'https://ingest.example/events'}]), /Invalid source type/);
  assert.throws(() => validateSources([{...baseEntry, verify: {type: 'http', source: 'idp', endpoint: 'https://idp.example/events'}}]), /Invalid source type/);
});

test('readHttp polls JSON with cursor query param, bearer token, and fails closed on HTTP error', async t => {
  const requests = [];
  const server = createServer((req, res) => {
    requests.push({url: req.url, auth: req.headers.authorization});
    if (req.url.includes('fail=1')) {
      res.writeHead(502).end('bad gateway');
      return;
    }
    if (req.url.includes('badjson=1')) {
      res.writeHead(200, {'Content-Type': 'application/json'}).end('{not-json');
      return;
    }
    res.writeHead(200, {'Content-Type': 'application/json'}).end(JSON.stringify({items: [], cursor: 'c-2'}));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const {port} = server.address();

  const res = await readHttp({
    type: 'http',
    endpoint: `http://127.0.0.1:${port}/logs?env=prod`,
    token: 'secret-poll-token',
  }, {cursor: 'c-1'}, AbortSignal.timeout(5000));
  assert.deepEqual(res, {items: [], cursor: 'c-2'});
  assert.equal(requests[0].url, '/logs?env=prod&cursor=c-1');
  assert.equal(requests[0].auth, 'Bearer secret-poll-token');

  await assert.rejects(() => readHttp({type: 'http', endpoint: `http://127.0.0.1:${port}/logs?fail=1`}, {}, AbortSignal.timeout(5000)), /HTTP poll failed/);
  await assert.rejects(() => readHttp({type: 'http', endpoint: `http://127.0.0.1:${port}/logs?badjson=1`}, {}, AbortSignal.timeout(5000)));
  assert.equal(requests[1].auth, undefined);

  const dir = mkdtempSync(join(tmpdir(), 'soc-http-tokenfile-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const tokenFile = join(dir, 'token');
  writeFileSync(tokenFile, '  file-bearer-secret\n', 'utf8');
  await readHttp({type: 'http', endpoint: `http://127.0.0.1:${port}/logs`, token: '   ', tokenFile}, {}, AbortSignal.timeout(5000));
  assert.equal(requests[3].auth, 'Bearer file-bearer-secret');
  await assert.rejects(() => readHttp({type: 'http', endpoint: `http://127.0.0.1:${port}/logs`}, {}, AbortSignal.abort(new Error('cancelled'))));
});

test('page normalizes website, server, auth, cloud, and firewall HTTP log events and redacts secrets', () => {
  const now = 1_700_000_000;
  const httpConfig = {type: 'http', tenant: 'alpha', source: 'ingest'};
  const payload = {
    nextCursor: 'cur-5',
    events: [
      {
        id: 'web-1',
        source_type: 'website',
        timestamp: new Date((now - 10) * 1000).toISOString(),
        level: 'warning',
        client_ip: '198.51.100.10',
        event_type: 'sqli_probe',
        method: 'GET',
        path: '/login?api_key=supersecret12345&user=admin',
        status: 403,
      },
      {
        event_id: 'srv-1',
        category: 'server',
        ts: (now - 8) * 1000,
        severity: 4,
        host: 'app-01.internal',
        action: 'unexpected_shell',
        message: 'spawned /bin/sh with password=MySecretPass99! from https://svc:topsecret@repo.local/x',
      },
      {
        externalId: 'auth-1',
        sourceType: 'auth',
        observedAt: now - 6,
        level: 'ERROR',
        user: 'alice@example.test',
        rule_id: 'brute_force',
        detail: 'Authorization: Basic dXNlcjpwYXNz JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig1234567890',
        mitre_techniques: ['T1110'],
      },
      {
        id: 'cld-1',
        source_type: 'cloud',
        created_at: now - 4,
        severity: 'critical',
        actor: 'arn:aws:iam::123456789012:role/deploy',
        eventType: 'iam_policy_tamper',
        message: '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBALeak\n-----END RSA PRIVATE KEY-----',
      },
      {
        id: 'fw-1',
        source_type: 'firewall',
        timestamp: now - 2,
        level: 'info',
        src_ip: '203.0.113.9',
        dst_ip: '10.0.0.5',
        dst_port: 22,
        action: 'drop_ssh_scan',
      },
    ],
  };

  const parsed = page(httpConfig, payload, now);
  assert.equal(parsed.cursor, 'cur-5');
  assert.equal(parsed.alerts.length, 5);

  const [web, srv, auth, cld, fw] = parsed.alerts;
  assert.equal(web.external, 'web-1');
  assert.equal(web.severity, 'medium');
  assert.equal(web.entity, '198.51.100.10');
  assert.equal(web.rule, 'sqli_probe');
  assert.match(web.detail, /api_key=\[redacted\]/);
  assert.doesNotMatch(web.detail, /supersecret12345/);

  assert.equal(srv.severity, 'high');
  assert.equal(srv.entity, 'app-01.internal');
  assert.equal(srv.time, now - 8);
  assert.doesNotMatch(srv.detail, /MySecretPass99!|topsecret/);
  assert.match(srv.detail, /password=\[redacted\]/);
  assert.match(srv.detail, /https:\/\/\[redacted\]@repo\.local/);

  assert.equal(auth.severity, 'high');
  assert.deepEqual(auth.techniques, ['T1110']);
  assert.doesNotMatch(auth.detail, /dXNlcjpwYXNz|eyJhbGciOiJIUzI1NiJ9/);

  assert.equal(cld.severity, 'critical');
  assert.doesNotMatch(cld.detail, /MIIBOgIBAAJBALeak/);

  assert.equal(fw.severity, 'low');
  assert.equal(fw.entity, '203.0.113.9');
  assert.equal(fw.rule, 'drop_ssh_scan');
  assert.match(fw.detail, /203\.0\.113\.9/);

  const arrayParsed = page(httpConfig, [{
    source_type: 'website',
    timestamp: now - 1,
    severity: 'high',
    entity: '198.51.100.22',
    rule: 'xss_attempt',
    detail: {payload: '<script>alert(1)</script>'},
  }, {
    id: 42,
    timestamp: now - 1,
    severity: 'high',
    user: '   ',
    src_ip: '10.0.0.8',
    rule: 'secret_leak',
    detail: {api_key: 'supersecret123', password: 'my secret'},
  }, {
    id: 'min-1',
    timestamp: now - 1,
    severity: 'low',
    entity: 'host-min',
    rule: 'minimal_rule',
  }], now);
  assert.equal(arrayParsed.cursor, null);
  assert.match(arrayParsed.alerts[0].external, /^http-[0-9a-f]{24}$/);
  assert.match(arrayParsed.alerts[0].detail, /<script>alert\(1\)<\/script>/);
  assert.equal(arrayParsed.alerts[1].external, '42');
  assert.equal(arrayParsed.alerts[1].entity, '10.0.0.8');
  assert.doesNotMatch(arrayParsed.alerts[1].detail, /supersecret123|my secret/);
  assert.match(arrayParsed.alerts[1].detail, /"api_key":"\[redacted\]"/);
  assert.match(arrayParsed.alerts[1].detail, /"password":"\[redacted\]"/);
  assert.equal(arrayParsed.alerts[2].detail, 'minimal_rule');
  assert.throws(() => page(httpConfig, [null], now), /Invalid mapped field/);
});
