ALTER TABLE users DROP COLUMN kdf_parallelism;
ALTER TABLE users DROP COLUMN kdf_memory;
ALTER TABLE users DROP COLUMN totp_secret;
ALTER TABLE users DROP COLUMN email_verification_sent_at;
ALTER TABLE users DROP COLUMN email_verification_hash;
ALTER TABLE users DROP COLUMN email_verified;
