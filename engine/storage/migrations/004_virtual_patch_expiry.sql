-- Schema v4: virtual patch rules carry an expiry timestamp.
--
-- A virtual patch is a normal rule row with `expires_at` set. The engine
-- removes expired rows on bootstrap, during an agent cycle and with the
-- explicit `patch expire` command. Existing rule rows stay permanent because
-- their `expires_at` is NULL.

ALTER TABLE rules ADD COLUMN expires_at INTEGER;
CREATE INDEX IF NOT EXISTS idx_rules_expires_at ON rules(expires_at);
