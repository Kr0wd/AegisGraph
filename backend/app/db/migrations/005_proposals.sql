-- Phase 10: durable proposals (drafts that only their owner can approve or reject). Expand-only: one new table, one
-- extra unique constraint on investigations and a trigger; no existing row or column is changed. Rollback = a later
-- migration that drops proposals, its trigger/function and investigations_id_user_key.
--
-- Approving a proposal only records a decision. Nothing in the database or the application executes it.

ALTER TABLE investigations ADD CONSTRAINT investigations_id_user_key UNIQUE (id, user_id);  -- target of the owner FK

CREATE TABLE proposals (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    investigation_id uuid NOT NULL,
    user_id          uuid NOT NULL REFERENCES users (id) ON DELETE RESTRICT,  -- the investigation's owner, enforced below
    action           text NOT NULL CHECK (action IN ('block_recommendation')),
    target           text NOT NULL CHECK (length(target) BETWEEN 1 AND 253),
    evidence_ids     jsonb NOT NULL
        CHECK (jsonb_typeof(evidence_ids) = 'array' AND jsonb_array_length(evidence_ids) BETWEEN 1 AND 60),
    -- Only a reported_malicious assessment can ever produce a proposal; a draft for anything else cannot be inserted.
    risk_verdict     text NOT NULL CHECK (risk_verdict = 'reported_malicious'),
    risk_score       integer NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    rules_version    text NOT NULL CHECK (length(rules_version) BETWEEN 1 AND 32),
    status           text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'approved', 'rejected')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    decided_at       timestamptz,
    decided_by       uuid REFERENCES users (id) ON DELETE RESTRICT,
    decision_note    text CHECK (decision_note IS NULL OR length(decision_note) <= 500),
    -- The owner linkage lives in the database: a proposal cannot name a user who does not own the investigation.
    FOREIGN KEY (investigation_id, user_id) REFERENCES investigations (id, user_id) ON DELETE CASCADE,
    UNIQUE (investigation_id, action, target),
    CHECK (
        (status = 'draft' AND decided_at IS NULL AND decided_by IS NULL AND decision_note IS NULL)
        OR (status <> 'draft' AND decided_at IS NOT NULL AND decided_by IS NOT NULL)
    ),
    CHECK (decided_by IS NULL OR decided_by = user_id)  -- owner-only decisions (documented: not four-eyes approval)
);
CREATE INDEX proposals_user_created_idx ON proposals (user_id, created_at DESC);

CREATE FUNCTION proposals_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status <> 'draft' THEN
        RAISE EXCEPTION 'a decided proposal cannot change' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.status = 'draft'
       OR (NEW.id, NEW.investigation_id, NEW.user_id, NEW.action, NEW.target, NEW.evidence_ids, NEW.risk_verdict,
           NEW.risk_score, NEW.rules_version, NEW.created_at)
          IS DISTINCT FROM
          (OLD.id, OLD.investigation_id, OLD.user_id, OLD.action, OLD.target, OLD.evidence_ids, OLD.risk_verdict,
           OLD.risk_score, OLD.rules_version, OLD.created_at) THEN
        RAISE EXCEPTION 'a draft proposal can only be approved or rejected' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = NEW.decided_by AND disabled_at IS NULL) THEN
        RAISE EXCEPTION 'the reviewer is not an active user' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    IF NEW.status = 'approved' AND NOT EXISTS (
        SELECT 1 FROM investigations i
        WHERE i.id = NEW.investigation_id AND i.user_id = NEW.user_id AND i.status = 'completed'
          AND i.report #>> '{risk,verdict}' = 'reported_malicious'
    ) THEN
        RAISE EXCEPTION 'only a reported_malicious assessment can be approved' USING ERRCODE = 'integrity_constraint_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER proposals_guard_update BEFORE UPDATE ON proposals FOR EACH ROW EXECUTE FUNCTION proposals_guard();

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'aegis_app') THEN
        GRANT SELECT, INSERT, UPDATE ON proposals TO aegis_app;  -- no DELETE: rows go only with an erased investigation
    END IF;
END
$$;
