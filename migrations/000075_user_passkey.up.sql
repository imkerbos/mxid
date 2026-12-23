-- WebAuthn passkeys, one row per credential. A second factor next to TOTP
-- (mxid_user_mfa); the user handle is random and shared by a user's rows so a
-- later passwordless login can map it back to the user. The public key is not
-- secret, but it never leaves the server: responses carry a DTO without it.
-- credential_id is unique per tenant so one authenticator credential can never
-- be registered to two accounts.
CREATE TABLE IF NOT EXISTS mxid_user_passkey (
    id                 BIGINT        PRIMARY KEY,
    tenant_id          BIGINT        NOT NULL,
    user_id            BIGINT        NOT NULL REFERENCES mxid_user(id) ON DELETE CASCADE,
    user_handle        BYTEA         NOT NULL,
    credential_id      BYTEA         NOT NULL,
    public_key         BYTEA         NOT NULL,
    attestation_type   VARCHAR(32)   NOT NULL DEFAULT '',
    attestation_format VARCHAR(32)   NOT NULL DEFAULT '',
    aaguid             BYTEA,
    sign_count         BIGINT        NOT NULL DEFAULT 0,
    transports         VARCHAR(128)  NOT NULL DEFAULT '',
    attachment         VARCHAR(16)   NOT NULL DEFAULT '',
    user_present       BOOLEAN       NOT NULL DEFAULT FALSE,
    user_verified      BOOLEAN       NOT NULL DEFAULT FALSE,
    backup_eligible    BOOLEAN       NOT NULL DEFAULT FALSE,
    backup_state       BOOLEAN       NOT NULL DEFAULT FALSE,
    name               VARCHAR(64)   NOT NULL,
    created_at         TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
    last_used_at       TIMESTAMPTZ,
    UNIQUE (tenant_id, credential_id)
);

CREATE INDEX IF NOT EXISTS idx_mxid_user_passkey_user_id ON mxid_user_passkey (user_id);
CREATE INDEX IF NOT EXISTS idx_mxid_user_passkey_user_handle ON mxid_user_passkey (tenant_id, user_handle);

-- The one WebAuthn user handle per user. Keyed by user_id so concurrent first
-- registrations converge on a single handle; FinishRegistration also locks
-- this row to keep the per-user passkey cap exact under concurrency.
CREATE TABLE IF NOT EXISTS mxid_user_passkey_handle (
    user_id     BIGINT       PRIMARY KEY REFERENCES mxid_user(id) ON DELETE CASCADE,
    tenant_id   BIGINT       NOT NULL,
    user_handle BYTEA        NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, user_handle)
);
