-- Email addresses are unique per tenant WITHOUT regard to case, as usernames
-- are since 000070/000071.
--
-- idx_user_tenant_email is on the raw value, so `A@x` and `a@x` could belong to
-- two accounts, and then nothing can say whose password-reset mail it is.
--
-- Two live accounts sharing an address stop this migration: which of them keeps
-- it is an administrator's decision. The error names user ids and never the
-- addresses, because it ends up in logs. That is also why the check exists at
-- all: CREATE UNIQUE INDEX would fail too, but it prints the address. Nothing
-- has changed at that point except schema_migrations, which golang-migrate leaves
-- at 76 and dirty; the message says how to reset it because the server image
-- carries no migrate command.
--
-- One DO block is one statement, so it applies whole or not at all, however the
-- file is run. The strongest lock comes first: DROP INDEX needs it anyway, and
-- a write slipping in after the check would reach the error that prints it.
DO $$
DECLARE
    v_groups bigint;
    v_ids    text;
BEGIN
    LOCK TABLE mxid_user IN ACCESS EXCLUSIVE MODE;

    SELECT count(*), string_agg(g.ids, ' ' ORDER BY g.first_id)
      INTO v_groups, v_ids
      FROM (SELECT min(id) AS first_id,
                   '{' || string_agg(id::text, ',' ORDER BY id) || '}' AS ids
              FROM mxid_user
             WHERE email IS NOT NULL AND deleted_at IS NULL
             GROUP BY tenant_id, lower(email)
            HAVING count(*) > 1) g;

    IF v_groups > 0 THEN
        RAISE EXCEPTION '% email address(es) are held by several users that differ only by case; user ids per address: %. Leave each address on one user, run: UPDATE schema_migrations SET version = 75, dirty = false; then start again', v_groups, v_ids;
    END IF;

    DROP INDEX IF EXISTS idx_user_tenant_email;
    CREATE UNIQUE INDEX IF NOT EXISTS uq_mxid_user_tenant_email_lower
        ON mxid_user (tenant_id, lower(email)) WHERE email IS NOT NULL AND deleted_at IS NULL;
END $$;
