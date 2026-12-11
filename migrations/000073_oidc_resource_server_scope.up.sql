-- Scopes a resource server declares (RFC 6749 §3.3). A client allowed the
-- resource may request them; a token bound to the resource carries the granted
-- ones in its `scope` claim (RFC 9068 §2.2.3). Names are unique per tenant, not
-- per resource: consent is recorded per app and scope name, so one name must
-- mean one thing across every resource an app can reach.
CREATE TABLE IF NOT EXISTS mxid_oidc_resource_server_scope (
    id                 BIGINT        PRIMARY KEY,
    tenant_id          BIGINT        NOT NULL,
    resource_server_id BIGINT        NOT NULL REFERENCES mxid_oidc_resource_server(id) ON DELETE CASCADE,
    name               VARCHAR(64)   NOT NULL,
    description        VARCHAR(512),
    created_at         TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_oidc_resource_server_scope_name UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS idx_oidc_resource_server_scope_server
    ON mxid_oidc_resource_server_scope (resource_server_id);
