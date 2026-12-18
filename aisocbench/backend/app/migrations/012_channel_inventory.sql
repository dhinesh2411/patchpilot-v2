ALTER TABLE channel_inventory RENAME TO old_channel_inventory;
CREATE TABLE channel_inventory (
 tenant_id TEXT NOT NULL REFERENCES tenants(id),
 channel TEXT NOT NULL CHECK(channel IN ('email','slack','teams','webhook','jira')),
 PRIMARY KEY (tenant_id,channel)
);
INSERT INTO channel_inventory SELECT * FROM old_channel_inventory;
DROP TABLE old_channel_inventory;
