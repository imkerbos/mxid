-- OAuth 2.0 protected resources (RFC 8707 targets). A client names one in the
-- `resource` parameter; a token issued for it carries the identifier as its
-- only `aud`. Which clients may ask for which resource lives in each app's
-- protocol_config (resource_server_ids), by id — so deleting a resource and
-- registering the same identifier again does not hand the new row the old
-- grants. Hard delete: the service refuses it while any app still lists the
-- id, and the audit chain keeps the deleted row.
CREATE TABLE IF NOT EXISTS mxid_oidc_resource_server (
    id          BIGINT        PRIMARY KEY,
    tenant_id   BIGINT        NOT NULL,
    identifier  VARCHAR(512)  NOT NULL,
    name        VARCHAR(128)  NOT NULL,
    description TEXT,
    status      SMALLINT      NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, identifier)
);
