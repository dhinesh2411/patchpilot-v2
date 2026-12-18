CREATE TABLE account_links (
 digest TEXT PRIMARY KEY, tenant_id TEXT NOT NULL REFERENCES tenants(id), email TEXT NOT NULL COLLATE NOCASE,
 role TEXT NOT NULL, purpose TEXT NOT NULL CHECK(purpose IN ('invite','reset')), expires_at INTEGER NOT NULL,
 UNIQUE(tenant_id,email,purpose)
);
CREATE UNIQUE INDEX pending_email ON account_links(email) WHERE purpose='invite';
