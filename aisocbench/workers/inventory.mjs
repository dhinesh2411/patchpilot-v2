// ingestTenants: tenants whose alerts arrive through the backend HTTP ingest path rather than an MCP source.
export function publishInventory(db,sources,routes,modelBound,now,ingestTenants=[]) {
  const tenants=new Set([...sources,...routes].map(item=>item.tenant).concat(ingestTenants));
  const exists=db.prepare('SELECT 1 FROM tenants WHERE id=?');
  const insert=db.prepare('INSERT INTO worker_inventory VALUES (?,?,?,?,?,?,?,?)');
  db.exec('BEGIN IMMEDIATE');
  try {
    db.exec('DELETE FROM worker_inventory');
    for(const tenant of tenants) {
      if(!exists.get(tenant))continue;
      const bound=sources.filter(s=>s.tenant===tenant);
      const voice=routes.find(r=>r.tenant===tenant);
      insert.run(tenant,bound.length,bound.filter(s=>s.verify).length,
        bound.reduce((n,s)=>n+(s.allowClosureFor?.length??0),0),
        Number(Boolean((bound.length||ingestTenants.includes(tenant))&&modelBound)),Number(Boolean(voice)),
        Number(Boolean(voice?.onCall.some(slot=>slot.from<=now && now<slot.until))),
        'disabled');
    }
    db.prepare("INSERT INTO runtime_publication VALUES ('worker',?) ON CONFLICT(service) DO UPDATE SET published_at=excluded.published_at").run(now);
    db.exec('COMMIT');
  } catch (err) { db.exec('ROLLBACK');throw err; }
}
