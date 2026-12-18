-- Fix foreign key mismatch: entity_relationships referenced correlation_entities(id) but
-- correlation_entities has a composite PK (tenant_id, id). SQLite rejects single-column FKs
-- against composite PKs. Recreate the table without those FKs (tenant_id FK is sufficient).
CREATE TABLE entity_relationships_v2 (
  tenant_id       TEXT NOT NULL REFERENCES tenants(id),
  id              TEXT NOT NULL,
  src_entity_id   TEXT NOT NULL,
  dst_entity_id   TEXT NOT NULL,
  relationship    TEXT NOT NULL CHECK (relationship IN ('authenticates_as','executes','connects_to','resolves_to','accesses','lateral_move_to','associated_with')),
  confidence      TEXT NOT NULL DEFAULT 'observed' CHECK (confidence IN ('observed','correlated','inferred')),
  evidence_refs   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(evidence_refs)),
  first_seen      INTEGER NOT NULL,
  last_seen       INTEGER NOT NULL,
  occurrence_count INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, id)
);
INSERT OR IGNORE INTO entity_relationships_v2 SELECT * FROM entity_relationships;
DROP TABLE entity_relationships;
ALTER TABLE entity_relationships_v2 RENAME TO entity_relationships;
CREATE INDEX entity_relationships_src ON entity_relationships(tenant_id, src_entity_id);
CREATE INDEX entity_relationships_dst ON entity_relationships(tenant_id, dst_entity_id);
