-- Phase 3a: investigations, evidence, append-only audit log. Additive only (new tables); rollback = drop them.

CREATE TABLE investigations (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         text NOT NULL CHECK (kind IN ('url', 'domain', 'ip', 'email')),
    host         text NOT NULL,
    host_class   text NOT NULL,
    -- Normalized submission. For emails this is '***@<domain>': the local part is never stored.
    target       text NOT NULL,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'completed', 'failed')),
    report       jsonb,
    actor        text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz
);
CREATE INDEX investigations_created_idx ON investigations (created_at DESC);

CREATE TABLE evidence (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    investigation_id uuid NOT NULL REFERENCES investigations (id) ON DELETE CASCADE,
    kind             text NOT NULL
        CHECK (kind IN ('verified_intel', 'observation', 'model_prediction', 'knowledge', 'llm_inference')),
    name             text NOT NULL,
    value            jsonb NOT NULL,  -- jsonb keeps true/1/"1" distinct
    source           text NOT NULL,
    version          text NOT NULL,
    UNIQUE (investigation_id, source, version, name)
);

-- No foreign key to investigations: audit rows must outlive a deleted investigation (erasure/retention).
CREATE TABLE audit_log (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at            timestamptz NOT NULL DEFAULT now(),
    actor         text NOT NULL,
    action        text NOT NULL CHECK (action ~ '^[a-z][a-z0-9_.]{0,63}$'),
    subject_id    uuid,
    inputs_sha256 text,
    details       jsonb NOT NULL DEFAULT '{}'
);

CREATE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only' USING ERRCODE = 'integrity_constraint_violation';
END
$$;
CREATE TRIGGER audit_log_no_update_delete BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- Least privilege: if the application connects as a separate role named aegis_app (create it before migrating),
-- it can only read and insert audit rows. The triggers above stop everyone else except an owner who drops them.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_app') THEN
        GRANT USAGE ON SCHEMA public TO aegis_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON investigations, evidence TO aegis_app;
        GRANT SELECT, INSERT ON audit_log TO aegis_app;
        GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO aegis_app;
    END IF;
END
$$;
