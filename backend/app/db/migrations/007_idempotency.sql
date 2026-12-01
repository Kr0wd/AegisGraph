-- Phase 13c: idempotency keys for investigation submissions. Expand-only (a nullable column and a partial unique index).
-- One live-or-finished run per (user, key); a failed run releases its key so the same request can be retried.
-- Rollback = drop the index and the column.
ALTER TABLE investigations ADD COLUMN idempotency_key text CHECK (length(idempotency_key) BETWEEN 8 AND 128);
CREATE UNIQUE INDEX investigations_idempotency_idx ON investigations (user_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL AND status <> 'failed';
