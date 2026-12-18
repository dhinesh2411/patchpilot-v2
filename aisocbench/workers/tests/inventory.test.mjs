import assert from 'node:assert/strict';
import {test} from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {publishInventory} from '../inventory.mjs';
test('publishes only aggregate tenant policy facts and retires withdrawn routes',()=>{
  const db=new DatabaseSync(':memory:');
  try {
    for(const file of ['001_identity.sql','010_tenant_runtime_inventory.sql'])db.exec(readFileSync(new URL('../../backend/app/migrations/'+file,import.meta.url),'utf8'));
    db.exec("INSERT INTO tenants VALUES ('one','One'); INSERT INTO tenants VALUES ('two','Two')");
    const sources=[{tenant:'one',endpoint:'https://private.example',secret:'restricted',allowClosureFor:['private-rule'],verify:{}}];
    publishInventory(db,sources,[{tenant:'two',onCall:[{from:10,until:20,number:'+12025550123'}]}],true,14);
    const rows=db.prepare('SELECT * FROM worker_inventory ORDER BY tenant_id').all();
    assert.equal(rows[0].verifier_count,1);assert.equal(rows[0].model_bound,1);assert.equal(rows[1].on_call,1);
    assert.doesNotMatch(JSON.stringify(rows),/private|restricted|1202555/);
    publishInventory(db,[],[],false,30);
    assert.equal(db.prepare('SELECT count(*) AS n FROM worker_inventory').get().n,0);
    assert.equal(db.prepare('SELECT published_at FROM runtime_publication').get().published_at,30);
    publishInventory(db,[],[],true,40,['two','missing']);
    const ingest=db.prepare('SELECT * FROM worker_inventory').all();
    assert.equal(ingest.length,1);assert.equal(ingest[0].tenant_id,'two');assert.equal(ingest[0].model_bound,1);assert.equal(ingest[0].source_count,0);
  } finally {db.close();}
});
