-- Phase 3b: users, per-user API tokens (SHA-256 hashes only), and ownership of investigations.
-- Expand-only: new tables and nullable columns. Rows created before this migration have no owner and are
-- invisible to every user (all reads filter on user_id). Rollback = drop the new columns/tables.

CREATE TABLE users (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name        text NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9_.-]{1,63}$'),
    created_at  timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz
);

CREATE TABLE api_tokens (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_sha256  text NOT NULL UNIQUE CHECK (token_sha256 ~ '^[0-9a-f]{64}$'),  -- the raw token is never stored
    label         text NOT NULL DEFAULT '' CHECK (length(label) <= 64),
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz,
    revoked_at    timestamptz
);

-- The history API stores graph indicators (ip, domain, hash, cve, actor) as well as submissions, and a hash,
-- CVE or actor has no host.
ALTER TABLE investigations
    ADD COLUMN user_id  uuid REFERENCES users (id) ON DELETE CASCADE,
    ADD COLUMN workflow text,
    ALTER COLUMN host DROP NOT NULL,
    ALTER COLUMN host_class DROP NOT NULL,
    DROP CONSTRAINT investigations_kind_check,
    ADD CONSTRAINT investigations_kind_check
        CHECK (kind IN ('url', 'domain', 'ip', 'email', 'hash', 'cve', 'actor'));
CREATE INDEX investigations_user_created_idx ON investigations (user_id, created_at DESC);

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_app') THEN
        GRANT SELECT, INSERT, UPDATE ON users, api_tokens TO aegis_app;  -- no DELETE: revoke, do not erase
    END IF;
END
$$;
