-- Phase 13b: token expiry and a minimal admin role. Expand-only. Tokens issued before this migration keep a NULL
-- expires_at (they never expire until revoked or rotated); new tokens get one. Nobody is an admin until an operator
-- runs `python -m app.db.users admin <name>`. Rollback = drop the two columns.
ALTER TABLE api_tokens ADD COLUMN expires_at timestamptz;
ALTER TABLE users ADD COLUMN is_admin boolean NOT NULL DEFAULT false;
