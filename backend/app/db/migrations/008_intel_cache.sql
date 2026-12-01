-- Phase 14a: persistent threat-intel answer cache, shared by every process and surviving restarts. Expand-only (a new
-- table). Holds only answers about public indicators (listed / not_listed, never a failure), keyed by a hash of the
-- request, and never a mock answer. Rows past expires_at are ignored and pruned on write. Rollback = DROP TABLE intel_cache.
CREATE TABLE intel_cache (
    provider   text        NOT NULL,
    cache_key  text        NOT NULL,
    result     jsonb       NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (provider, cache_key)
);
CREATE INDEX intel_cache_expires_idx ON intel_cache (expires_at);
