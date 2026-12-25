-- Created before the other is dropped, so the table always has one of them.
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_tenant_email
    ON mxid_user (tenant_id, email) WHERE email IS NOT NULL AND deleted_at IS NULL;

DROP INDEX IF EXISTS uq_mxid_user_tenant_email_lower;
