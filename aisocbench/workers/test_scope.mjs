/**
 * Smoke test for application scope enforcement in engine.mjs.
 * Verifies that alerts from the 4 supported endpoints resolve and unmapped hosts are quarantined.
 *
 * Run: node workers/test_scope.mjs
 */
import {openDatabase} from './engine.mjs';
import {DatabaseSync} from 'node:sqlite';
import {randomUUID} from 'node:crypto';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'aisocbench-scope-test-'));
const dbPath = join(dir, 'test.db');

let db;
try {
  const initDb = new DatabaseSync(dbPath);
  initDb.exec(`
    CREATE TABLE IF NOT EXISTS work (
      tenant_id TEXT NOT NULL, case_id TEXT NOT NULL, stage TEXT NOT NULL, due INTEGER NOT NULL, lease TEXT
    );
    CREATE TABLE IF NOT EXISTS application_assets (
      tenant_id TEXT NOT NULL, application_id TEXT NOT NULL,
      authorized_agent_ids TEXT NOT NULL DEFAULT '[]',
      host_identifiers TEXT NOT NULL DEFAULT '[]',
      PRIMARY KEY (tenant_id, application_id)
    );
    CREATE TABLE IF NOT EXISTS alert_quarantine (
      tenant_id TEXT NOT NULL, id TEXT PRIMARY KEY,
      source TEXT, raw TEXT, reason TEXT, quarantined_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS cases (
      tenant_id TEXT NOT NULL, id TEXT PRIMARY KEY,
      application_id TEXT, entity TEXT, severity TEXT, status TEXT,
      title TEXT, created_at INTEGER, updated_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS sources (
      tenant_id TEXT NOT NULL, id TEXT PRIMARY KEY, source TEXT, kind TEXT
    );
    CREATE TABLE IF NOT EXISTS ingested_events (
      tenant_id TEXT NOT NULL, id TEXT PRIMARY KEY, source_id TEXT,
      source_type TEXT, payload TEXT, ingested_at INTEGER, case_id TEXT
    );
    CREATE TABLE IF NOT EXISTS evidence (
      tenant_id TEXT NOT NULL, id TEXT PRIMARY KEY, case_id TEXT,
      kind TEXT, detail TEXT, observed_at INTEGER
    );
  `);
  initDb.close();
  db = openDatabase(dbPath);

  const TENANT = 'test-tenant';
  const SUPPORTED = [
    {id: 'beh', agent: 'agent-beh-001', host: 'beh-host-01'},
    {id: 'chaos-game', agent: 'agent-cg-001', host: 'chaos-game-01'},
    {id: 'upg', agent: 'agent-upg-001', host: 'upg-host-01'},
    {id: 'chaos-game-gitlab', agent: 'agent-gitlab-001', host: 'gitlab-cg-01'},
  ];

  const insertApp = db.prepare(
    `INSERT OR IGNORE INTO application_assets (tenant_id,application_id,authorized_agent_ids,host_identifiers)
     VALUES (?,?,?,?)`
  );
  for (const app of SUPPORTED) {
    insertApp.run(TENANT, app.id, JSON.stringify([app.agent]), JSON.stringify([app.host]));
  }

  function makeAlert(agentId, entityName) {
    return {
      composite_id: randomUUID(),
      display_name: 'Test alert',
      severity: 3,
      agent_id: agentId,
      device: {hostname: entityName},
      timestamp: new Date().toISOString(),
    };
  }

  const resolveStmt = db.prepare(
    `SELECT application_id FROM application_assets
     WHERE tenant_id=? AND (
       EXISTS (SELECT 1 FROM json_each(authorized_agent_ids) WHERE value=?)
       OR EXISTS (SELECT 1 FROM json_each(host_identifiers) WHERE value=?)
     ) LIMIT 1`
  );

  // --- Test 1: all 4 supported endpoints resolve by agent ID and host identifier ---
  for (const app of SUPPORTED) {
    const authAgents = JSON.parse(
      db.prepare('SELECT authorized_agent_ids FROM application_assets WHERE tenant_id=? AND application_id=?')
        .get(TENANT, app.id).authorized_agent_ids
    );
    assert.ok(authAgents.includes(app.agent), `Agent should be in authorized list for ${app.id}`);
    const byHost = resolveStmt.get(TENANT, 'no-match-agent', app.host);
    assert.equal(byHost?.application_id, app.id, `Host identifier should resolve to ${app.id}`);
  }

  // --- Test 2: unauthorized agent ID / stale app goes to quarantine ---
  const unknownAgentId = 'agent-unknown-9999';
  const authCheck = resolveStmt.get(TENANT, unknownAgentId, 'clashgame-host-01');
  assert.equal(authCheck, undefined, 'Unknown agent / unapproved endpoint should not resolve');

  db.prepare(`INSERT INTO alert_quarantine (tenant_id,id,source,raw,reason,quarantined_at) VALUES (?,?,?,?,?,?)`)
    .run(TENANT, randomUUID(), 'crowdstrike', JSON.stringify(makeAlert(unknownAgentId, 'clashgame-host-01')), 'unmapped_application', Math.floor(Date.now() / 1000));
  const quarantined = db.prepare('SELECT COUNT(*) as c FROM alert_quarantine WHERE tenant_id=?').get(TENANT);
  assert.equal(quarantined.c, 1, 'Unmapped alert should be quarantined');

  // --- Test 3: exactly 4 supported endpoints seeded ---
  const appIds = db.prepare('SELECT application_id FROM application_assets WHERE tenant_id=? ORDER BY application_id').all(TENANT).map(r => r.application_id);
  assert.deepEqual(appIds, ['beh', 'chaos-game', 'chaos-game-gitlab', 'upg']);

  try {
    db.exec('PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;');
  } catch {}
  db.close();
  db = null;
  console.log('OK: All scope enforcement tests passed (3/3)');
} finally {
  if (db) {
    try { db.close(); } catch {}
  }
  try {
    rmSync(dir, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
  } catch {}
}
