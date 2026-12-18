CREATE TABLE tenants (id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE users (
 id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), email TEXT NOT NULL COLLATE NOCASE UNIQUE,
 role TEXT NOT NULL CHECK(role IN ('super_admin','tenant_admin','soc_manager','soc_analyst','threat_hunter','intelligence_analyst','security_engineer','viewer')),
 password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1))
);
CREATE TABLE sessions (digest TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 issued_at INTEGER NOT NULL, last_seen INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX sessions_by_user ON sessions(user_id);
CREATE TABLE login_budget (bucket TEXT PRIMARY KEY, since INTEGER NOT NULL, attempts INTEGER NOT NULL);
CREATE TABLE access_log (id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX access_by_tenant ON access_log(tenant_id,at DESC,id DESC);
