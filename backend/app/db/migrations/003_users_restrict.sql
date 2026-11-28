-- Phase 3b follow-up: deleting a user must never silently erase investigation history or tokens.
-- 002 created these foreign keys with ON DELETE CASCADE; RESTRICT makes a DELETE of a user that still owns rows
-- fail instead. Users are disabled (users.disabled_at), not deleted. Rollback = recreate the keys with CASCADE.

ALTER TABLE investigations
    DROP CONSTRAINT investigations_user_id_fkey,
    ADD CONSTRAINT investigations_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT;
ALTER TABLE api_tokens
    DROP CONSTRAINT api_tokens_user_id_fkey,
    ADD CONSTRAINT api_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE RESTRICT;
